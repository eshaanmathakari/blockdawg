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


# ---------------------------------------------------------------------------
# Pure-Python Solidity Semantic & Dataflow Analyzer (no solc required)
# ---------------------------------------------------------------------------

from dataclasses import dataclass, field


def _sem_find_matching(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _sem_line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _split_top_level_args(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = text[start:idx].strip()
            if item:
                parts.append(item)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _split_statements(body: str, base_offset: int = 0) -> list[tuple[int, int, str]]:
    """Split a block body into top-level statements with (start, end, text) offsets."""
    stmts: list[tuple[int, int, str]] = []
    n = len(body)
    i = 0
    start = 0
    brace_depth = 0
    paren_depth = 0
    while i < n:
        ch = body[i]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
            if brace_depth == 0 and paren_depth == 0:
                chunk = body[start : i + 1].strip()
                if chunk:
                    # Peek ahead for `else` / `catch` or call-option args `(` after `.call{value: x}`
                    j = i + 1
                    while j < n and body[j].isspace():
                        j += 1
                    if j < n and (body[j] in "(." or re.match(r"^(?:else|catch)\b", body[j:])):
                        i += 1
                        continue
                    stmts.append((base_offset + start, base_offset + i + 1, chunk))
                start = i + 1
        elif ch == ";" and brace_depth == 0 and paren_depth == 0:
            chunk = body[start : i + 1].strip()
            if chunk:
                stmts.append((base_offset + start, base_offset + i + 1, chunk))
            start = i + 1
        i += 1
    tail = body[start:].strip()
    if tail:
        stmts.append((base_offset + start, base_offset + n, tail))
    return stmts


@dataclass(frozen=True)
class StateVar:
    name: str
    type_str: str
    is_constant: bool
    is_immutable: bool
    is_mapping: bool
    is_bool: bool
    is_address: bool
    line: int
    contract_name: str


@dataclass(frozen=True)
class ModifierDef:
    name: str
    params: str
    body: str
    start: int
    end: int
    line: int
    contract_name: str


@dataclass(frozen=True)
class FunctionDef:
    name: str
    kind: str  # "function" | "constructor" | "receive" | "fallback"
    params: str
    param_names: frozenset[str]
    address_params: frozenset[str]
    bytes_params: frozenset[str]
    visibility: str  # "public" | "external" | "internal" | "private" | ""
    mutability: str  # "pure" | "view" | "payable" | ""
    modifier_clause: str
    modifier_names: tuple[str, ...]
    return_clause: str
    body: str
    header_start: int
    header_end: int
    body_start: int
    body_end: int
    header_line: int
    body_start_line: int
    end_line: int
    contract_name: str
    is_virtual: bool
    is_override: bool


@dataclass(frozen=True)
class ContractDef:
    name: str
    kind: str  # "contract" | "abstract contract" | "library" | "interface"
    bases: tuple[str, ...]
    start: int
    open_brace: int
    close_brace: int
    line: int
    state_vars: tuple[StateVar, ...]
    modifiers: tuple[ModifierDef, ...]
    functions: tuple[FunctionDef, ...]
    constructors: tuple[FunctionDef, ...]


@dataclass(frozen=True)
class ExternalCallSite:
    offset: int
    line: int
    kind: str  # "call" | "send" | "transfer" | "safeTransfer" | "safeTransferFrom" | "safeMint"
    target: str
    raw_text: str


@dataclass(frozen=True)
class CeiViolation:
    fn_name: str
    contract_name: str
    call_offset: int
    call_line: int
    call_kind: str
    call_in_fn: str
    write_offset: int
    write_line: int
    write_in_fn: str
    write_expr: str
    is_cross_helper: bool


@dataclass(frozen=True)
class SolidityProgram:
    contracts: tuple[ContractDef, ...]
    standalone_functions: tuple[FunctionDef, ...]
    code: str
    raw_source: str


_SEM_CONTRACT_HDR_RE = re.compile(
    r"\b(abstract\s+contract|interface|library|contract)\s+([A-Za-z_$][\w$]*)"
    r"(?:\s+is\s+([^{;]+))?\s*\{"
)
_SEM_FUNC_HDR_RE = re.compile(
    r"\b(function)\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*([^{;]*)\{"
)
_SEM_CTOR_HDR_RE = re.compile(
    r"\b(constructor)\s*\(([^)]*)\)\s*([^{;]*)\{"
)
_SEM_MOD_HDR_RE = re.compile(
    r"\bmodifier\s+([A-Za-z_$][\w$]*)(?:\s*\(([^)]*)\))?\s*([^{;]*)\{"
)
_SEM_STATE_VAR_RE = re.compile(
    r"^\s*(mapping\s*\(.+\)|(?:u?int\d*|bool|address|bytes\d*|string|bytes|[A-Z_$][\w$]*)(?:\s*\[\s*\])*)"
    r"\s+(?:(?:public|private|internal|constant|immutable|payable|override)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:=[^;]*)?;\s*$",
    re.DOTALL,
)
_SEM_LOCAL_DECL_RE = re.compile(
    r"^\s*(?:u?int\d*|bool|address|bytes\d*|string|fixed|ufixed|bytes|mapping\b|[A-Z_$][\w$]*)"
    r"(?:\s*\[\s*\])*\s+(?:(?:memory|storage|calldata|payable)\s+)*([A-Za-z_$][\w$]*)\s*(?:=|;)"
)
_SEM_MUTATION_RE = re.compile(
    r"(?<![=!<>])=(?![=>])|[+\-*/%&|^]=|\+\+|--|\.(?:push|pop)\s*\(|\bdelete\s+"
)
_SEM_LHS_BARE_IDENT_RE = re.compile(
    r"^\s*([A-Za-z_$][\w$]*)\s*(?:(?<![=!<>])=(?![=>])|[+\-*/%&|^]=|\+\+|--)"
)
_SEM_CALL_MOD_RESERVED = frozenset(
    {
        "public", "external", "internal", "private", "pure", "view", "payable",
        "virtual", "override", "returns", "memory", "calldata", "storage",
    }
)
_KNOWN_EXTERNAL_AUTH_MODIFIERS = frozenset(
    {
        "onlyOwner", "onlyAdmin", "onlyRole", "onlyAuthorized", "onlyGovernance",
        "onlyMinter", "onlyKeeper", "onlyController", "onlyOperator", "onlyGuardian",
        "onlyFactory", "onlyRouter", "onlyPauser", "onlyUpgrader", "auth", "restricted",
        "requiresAuth", "whenNotPausedAndAuthorized", "initializer", "reinitializer",
        "onlyInitializing", "isOwner", "isAdmin",
    }
)
_KNOWN_EXTERNAL_REENTRANCY_MODIFIERS = frozenset({"nonReentrant", "noReentrant", "lock"})
_CALLER_EXPR = r"(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))"
_ZERO_ADDR_EXPR = r"address\s*\(\s*0\s*\)"
_EXT_CALL_RE = re.compile(
    r"(\b[A-Za-z_$][\w$]*(?:\s*\([^()]*\))?(?:\s*\.\s*[A-Za-z_$][\w$]*)*)"
    r"\s*\.\s*(call|send|transfer|safeTransfer|safeTransferFrom|safeMint)\s*(?:\{[^{}]*\})?\s*\("
)
_ABI_DECODE_ASSIGN_RE = re.compile(
    r"(?:\(([^()]+)\)|(?:address|bytes\d*|uint\d*|int\d*|string|bytes)\s+(?:(?:memory|calldata|payable)\s+)?([A-Za-z_$][\w$]*))"
    r"\s*=\s*abi\s*\.\s*decode\s*\(\s*([A-Za-z_$][\w$]*)\s*,"
)
_SIMPLE_ALIAS_RE = re.compile(
    r"(?:address|bytes\d*|bytes|uint\d*|int\d*)\s+(?:(?:memory|calldata|payable)\s+)?([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:(?:address|payable|uint160|bytes)\s*\(\s*)*([A-Za-z_$][\w$]*)"
)
_INTERNAL_CALL_RE = re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(")
_CALL_BUILTINS = frozenset(
    {
        "require", "assert", "revert", "emit", "if", "for", "while", "return",
        "keccak256", "sha256", "ripemd160", "ecrecover", "abi", "address",
        "payable", "uint256", "uint128", "uint160", "uint64", "uint32", "uint8",
        "int256", "int128", "int8", "bytes", "bytes32", "bytes4", "string",
        "bool", "super", "selfdestruct", "suicide", "delete", "new", "type",
        "mulmod", "addmod", "gasleft", "blockhash",
    }
)
_INIT_NAME_RE = re.compile(
    r"^(?:(?:re)?initialize(?:V\d+)?|init|setup|initPool|configureInitial|initializePool|initVault)$",
    re.IGNORECASE,
)
_FLASHLOAN_CALLBACK_RE = re.compile(
    r"^(?:onFlashLoan|executeOperation|receiveFlashLoan|uniswapV3FlashCallback|"
    r"pancakeV3FlashCallback|uniswapV2Call|pancakeCall|algebraFlashCallback|"
    r"onFlashSwap|callFunction)$"
)
_GOV_VOTE_FN_RE = re.compile(
    r"(?:castvote|castballot|submitvote|vote|supportproposal|tallyvote)",
    re.IGNORECASE,
)
_UPGRADE_FN_RE = re.compile(
    r"^(?:_authorizeUpgrade|upgradeTo|upgradeToAndCall|setImplementation|"
    r"swapLogic|updateImplementation|setLogic|changeImplementation)$"
)
_EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def _extract_modifier_names(mod_clause: str) -> tuple[str, ...]:
    cleaned = re.sub(r"\breturns\s*\([^)]*\)", " ", mod_clause)
    cleaned = re.sub(r"\boverride\s*\([^)]*\)", " ", cleaned)
    # Remove parenthesized modifier arguments to keep just identifiers
    cleaned = re.sub(r"\([^)]*\)", " ", cleaned)
    names: list[str] = []
    for m in re.finditer(r"\b([A-Za-z_$][\w$]*)\b", cleaned):
        tok = m.group(1)
        if tok not in _SEM_CALL_MOD_RESERVED:
            names.append(tok)
    return tuple(names)


def _extract_param_sets(params: str) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    all_names: set[str] = set()
    addr_names: set[str] = set()
    bytes_names: set[str] = set()
    for chunk in _split_top_level_args(params):
        name_m = re.search(r"\b([A-Za-z_$][\w$]*)\s*$", chunk)
        if not name_m:
            continue
        pname = name_m.group(1)
        if pname in _SEM_CALL_MOD_RESERVED:
            continue
        all_names.add(pname)
        if re.match(r"^\s*address\b", chunk):
            addr_names.add(pname)
        elif re.match(r"^\s*bytes\s+(?:memory|calldata)\b", chunk):
            bytes_names.add(pname)
    return frozenset(all_names), frozenset(addr_names), frozenset(bytes_names)


def _build_func_def(
    code: str,
    kind: str,
    name: str,
    params: str,
    mod_clause: str,
    header_start: int,
    header_end: int,
    open_idx: int,
    close_idx: int,
    contract_name: str,
) -> FunctionDef:
    p_all, p_addr, p_bytes = _extract_param_sets(params)
    vis = ""
    for v in ("external", "public", "internal", "private"):
        if re.search(rf"\b{v}\b", mod_clause):
            vis = v
            break
    mut = ""
    for mu in ("pure", "view", "payable"):
        if re.search(rf"\b{mu}\b", mod_clause):
            mut = mu
            break
    ret_m = re.search(r"\breturns\s*\(([^)]*)\)", mod_clause)
    ret_clause = ret_m.group(1) if ret_m else ""
    body = code[open_idx + 1 : close_idx]
    return FunctionDef(
        name=name,
        kind=kind,
        params=params,
        param_names=p_all,
        address_params=p_addr,
        bytes_params=p_bytes,
        visibility=vis,
        mutability=mut,
        modifier_clause=mod_clause,
        modifier_names=_extract_modifier_names(mod_clause),
        return_clause=ret_clause,
        body=body,
        header_start=header_start,
        header_end=header_end,
        body_start=open_idx + 1,
        body_end=close_idx,
        header_line=_sem_line_of(code, header_start),
        body_start_line=_sem_line_of(code, open_idx),
        end_line=_sem_line_of(code, close_idx),
        contract_name=contract_name,
        is_virtual=bool(re.search(r"\bvirtual\b", mod_clause)),
        is_override=bool(re.search(r"\boverride\b", mod_clause)),
    )


def _parse_contract_members(
    code: str,
    contract_name: str,
    open_brace: int,
    close_brace: int,
) -> tuple[tuple[StateVar, ...], tuple[ModifierDef, ...], tuple[FunctionDef, ...], tuple[FunctionDef, ...]]:
    state_vars: list[StateVar] = []
    modifiers: list[ModifierDef] = []
    functions: list[FunctionDef] = []
    constructors: list[FunctionDef] = []

    i = open_brace + 1
    while i < close_brace:
        # Skip whitespace
        while i < close_brace and code[i].isspace():
            i += 1
        if i >= close_brace:
            break
        tail = code[i:close_brace]

        # Match function
        fm = _SEM_FUNC_HDR_RE.match(tail)
        if fm:
            br = i + fm.end() - 1
            cl = _sem_find_matching(code, br)
            if cl != -1 and cl <= close_brace:
                functions.append(
                    _build_func_def(
                        code, "function", fm.group(2), fm.group(3), fm.group(4),
                        i, i + fm.end(), br, cl, contract_name,
                    )
                )
                i = cl + 1
                continue

        # Match constructor
        cm = _SEM_CTOR_HDR_RE.match(tail)
        if cm:
            br = i + cm.end() - 1
            cl = _sem_find_matching(code, br)
            if cl != -1 and cl <= close_brace:
                constructors.append(
                    _build_func_def(
                        code, "constructor", "constructor", cm.group(2), cm.group(3),
                        i, i + cm.end(), br, cl, contract_name,
                    )
                )
                i = cl + 1
                continue

        # Match receive / fallback
        rfm = re.match(r"\b(receive|fallback)\s*\(([^)]*)\)\s*([^{;]*)\{", tail)
        if rfm:
            br = i + rfm.end() - 1
            cl = _sem_find_matching(code, br)
            if cl != -1 and cl <= close_brace:
                functions.append(
                    _build_func_def(
                        code, rfm.group(1), rfm.group(1), rfm.group(2), rfm.group(3),
                        i, i + rfm.end(), br, cl, contract_name,
                    )
                )
                i = cl + 1
                continue

        # Match modifier
        mm = _SEM_MOD_HDR_RE.match(tail)
        if mm:
            br = i + mm.end() - 1
            cl = _sem_find_matching(code, br)
            if cl != -1 and cl <= close_brace:
                modifiers.append(
                    ModifierDef(
                        name=mm.group(1),
                        params=mm.group(2) or "",
                        body=code[br + 1 : cl],
                        start=i,
                        end=cl + 1,
                        line=_sem_line_of(code, i),
                        contract_name=contract_name,
                    )
                )
                i = cl + 1
                continue

        # Skip struct / enum / event / error / using / abstract decls or read state var up to `;` or `{`
        next_semi = code.find(";", i, close_brace)
        next_open = code.find("{", i, close_brace)
        if next_open != -1 and (next_semi == -1 or next_open < next_semi):
            cl = _sem_find_matching(code, next_open)
            if cl == -1 or cl > close_brace:
                break
            i = cl + 1
            continue
        if next_semi == -1:
            break
        stmt = code[i : next_semi + 1]
        if not re.match(r"^\s*(?:event|error|using|type|function|modifier|constructor|struct|enum)\b", stmt):
            sm = _SEM_STATE_VAR_RE.match(stmt)
            if sm:
                type_str = sm.group(1).strip()
                vname = sm.group(2)
                state_vars.append(
                    StateVar(
                        name=vname,
                        type_str=type_str,
                        is_constant=bool(re.search(r"\bconstant\b", stmt)),
                        is_immutable=bool(re.search(r"\bimmutable\b", stmt)),
                        is_mapping=type_str.startswith("mapping"),
                        is_bool=type_str == "bool",
                        is_address=bool(re.match(r"^address\b", type_str)),
                        line=_sem_line_of(code, i),
                        contract_name=contract_name,
                    )
                )
        i = next_semi + 1

    return tuple(state_vars), tuple(modifiers), tuple(functions), tuple(constructors)


def parse_solidity_program(code: str, raw_source: str = "") -> SolidityProgram:
    """Parse comment/string-masked Solidity source into a lightweight semantic AST."""
    contracts: list[ContractDef] = []
    contract_spans: list[tuple[int, int]] = []

    for m in _SEM_CONTRACT_HDR_RE.finditer(code):
        open_idx = m.end() - 1
        close_idx = _sem_find_matching(code, open_idx)
        if close_idx == -1:
            continue
        # Skip nested matches (rare/malformed)
        if any(s <= m.start() < e for s, e in contract_spans):
            continue
        contract_spans.append((m.start(), close_idx + 1))
        kind = re.sub(r"\s+", " ", m.group(1).strip())
        name = m.group(2)
        bases_raw = m.group(3) or ""
        bases: list[str] = []
        for b in _split_top_level_args(bases_raw):
            bm = re.match(r"([A-Za-z_$][\w$]*)", b.strip())
            if bm:
                bases.append(bm.group(1))
        svars, mods, funcs, ctors = _parse_contract_members(code, name, open_idx, close_idx)
        contracts.append(
            ContractDef(
                name=name,
                kind=kind,
                bases=tuple(bases),
                start=m.start(),
                open_brace=open_idx,
                close_brace=close_idx,
                line=_sem_line_of(code, m.start()),
                state_vars=svars,
                modifiers=mods,
                functions=funcs,
                constructors=ctors,
            )
        )

    standalone: list[FunctionDef] = []
    for fm in _SEM_FUNC_HDR_RE.finditer(code):
        if any(s <= fm.start() < e for s, e in contract_spans):
            continue
        open_idx = fm.end() - 1
        close_idx = _sem_find_matching(code, open_idx)
        if close_idx == -1:
            continue
        standalone.append(
            _build_func_def(
                code, "function", fm.group(2), fm.group(3), fm.group(4),
                fm.start(), fm.end(), open_idx, close_idx, "",
            )
        )

    return SolidityProgram(
        contracts=tuple(contracts),
        standalone_functions=tuple(standalone),
        code=code,
        raw_source=raw_source or code,
    )


def _body_has_direct_auth_check(text: str) -> bool:
    """Detect genuine caller authorization checks (excluding zero-addr or balance checks)."""
    # Strip string literals already assumed masked by caller.
    if re.search(r"\b(?:_checkOwner|_checkRole)\s*\(", text):
        return True
    if re.search(rf"\brequire\s*\([^;]*\bhasRole\s*\([^;]*{_CALLER_EXPR}", text, re.DOTALL):
        return True
    if re.search(rf"\bif\s*\(\s*!\s*hasRole\s*\([^)]*{_CALLER_EXPR}[^)]*\)\s*(?:\{{[^}}]*\}}\s*|\s*)revert\b", text, re.DOTALL):
        return True
    if re.search(r"\bhasRole\s*\(", text) and re.search(r"\brequire\s*\([^;]*\bhasRole\s*\(", text):
        return True

    # Inspect every `require(...)` condition
    for rm in re.finditer(r"\brequire\s*\(", text):
        close = _sem_find_matching(text, rm.end() - 1, "(", ")")
        if close == -1:
            continue
        cond = text[rm.end() : close]
        if _condition_is_auth(cond, positive_guard=True):
            return True

    # Inspect every `if (...) revert` condition
    for im in re.finditer(r"\bif\s*\(", text):
        close = _sem_find_matching(text, im.end() - 1, "(", ")")
        if close == -1:
            continue
        cond = text[im.end() : close]
        after = text[close + 1 : close + 160]
        if re.match(r"\s*\{?\s*revert\b", after) and _condition_is_auth(cond, positive_guard=False):
            return True
    return False


def _condition_is_auth(cond: str, *, positive_guard: bool) -> bool:
    """Return True if a require/if-revert boolean expression enforces caller identity/role."""
    # Exclude trivial zero-address check `msg.sender != address(0)` / `msg.sender == address(0)`
    cleaned = re.sub(rf"{_CALLER_EXPR}\s*[!=]=\s*{_ZERO_ADDR_EXPR}", " ", cond)
    cleaned = re.sub(rf"{_ZERO_ADDR_EXPR}\s*[!=]=\s*{_CALLER_EXPR}", " ", cleaned)

    # Reject balance comparisons like `balances[msg.sender] >= ...` as auth checks
    if re.search(rf"\b[A-Za-z_$][\w$]*\s*\[\s*{_CALLER_EXPR}\s*\]\s*[<>]=", cleaned):
        cleaned = re.sub(rf"\b[A-Za-z_$][\w$]*\s*\[\s*{_CALLER_EXPR}\s*\]\s*[<>]=[^&|]+", " ", cleaned)

    # Positive equality in require (`require(msg.sender == owner)` or `require(owner == msg.sender)`)
    # Negative inequality in if-revert (`if (msg.sender != owner) revert`)
    op = r"==" if positive_guard else r"!="
    if re.search(rf"{_CALLER_EXPR}\s*{op}\s*[A-Za-z_$][\w$]*", cleaned):
        return True
    if re.search(rf"[A-Za-z_$][\w$]*\s*(?:\([^)]*\))?\s*{op}\s*{_CALLER_EXPR}", cleaned):
        return True
    # Also tolerate `require(msg.sender != blocked)`? Wait: keep legacy parity for `require(msg.sender != other)`
    # only if NOT a role/address-zero check — actually `_SENDER_CHECK_RE` matched `!=` in require too,
    # except wait: in test_hardening `require(payer != msg.sender)` is rejected by SOL-016 (uses _bound).
    # For general SOL-001, `if (msg.sender != owner) revert` and `require(msg.sender == owner)` are the real checks.

    # Mapping/role lookup indexed by msg.sender (e.g., `roles[role][msg.sender]`, `authorized[msg.sender]`, `isAdmin[msg.sender]`)
    role_map_re = re.compile(
        rf"\b(?:authorized|isAuthorized|isAdmin|isOwner|isOperator|admins|owners|operators|"
        rf"keepers|minters|guardians|whitelisted|allowlisted|roles|_roles|council|governance|"
        rf"sentinels|trusted|allowedCallers|authorizedReporters|keepersMap|members|signers)"
        rf"\s*(?:\[[^\]]*\])*\[\s*{_CALLER_EXPR}\s*\]",
        re.IGNORECASE,
    )
    if positive_guard and role_map_re.search(cleaned):
        return True
    if not positive_guard and re.search(rf"!\s*{role_map_re.pattern}", cleaned, re.IGNORECASE):
        return True
    if not positive_guard and re.search(rf"{role_map_re.pattern}\s*==\s*false", cleaned, re.IGNORECASE):
        return True
    # Arbitrary nested mapping `require(_foo[role][msg.sender])` — 2D mapping lookup with caller
    nested_map = rf"\b[A-Za-z_$][\w$]*\s*\[[^\]]+\]\s*\[\s*{_CALLER_EXPR}\s*\]"
    if positive_guard and re.search(nested_map, cleaned):
        return True
    if not positive_guard and re.search(rf"!\s*{nested_map}", cleaned):
        return True

    # Helper predicate calls like `require(_isCouncil(msg.sender))` or `require(hasRole(ROLE, msg.sender))`
    if positive_guard and re.search(rf"\b[A-Za-z_$][\w$]*\s*\([^)]*{_CALLER_EXPR}[^)]*\)", cleaned):
        # Ignore self-balance or amount functions
        if not re.search(r"\b(?:balanceOf|getBalance|shares|allowance|nonce)\s*\(", cleaned):
            return True
    return False


def _extract_local_vars_for_fn(fn: FunctionDef) -> set[str]:
    local_vars = set(fn.param_names)
    if fn.return_clause:
        for chunk in _split_top_level_args(fn.return_clause):
            parts = chunk.split()
            if len(parts) >= 2:
                local_vars.add(parts[-1])
    for line in fn.body.splitlines():
        stripped = line.strip()
        dm = _SEM_LOCAL_DECL_RE.match(stripped)
        if dm:
            local_vars.add(dm.group(1))
            continue
        tm = re.match(r"^\(([^)]+)\)\s*=", stripped)
        if tm:
            for item in tm.group(1).split(","):
                parts = item.strip().split()
                if len(parts) >= 2:
                    local_vars.add(parts[-1])
    return local_vars


def _is_local_tuple_assign(stripped: str, local_vars: set[str]) -> bool:
    tm = re.match(r"^\(([^)]+)\)\s*=", stripped)
    if not tm:
        return False
    items = [item.strip() for item in tm.group(1).split(",") if item.strip()]
    if not items:
        return False
    for item in items:
        parts = item.split()
        if len(parts) >= 2:
            continue
        if parts[0] in local_vars:
            continue
        return False
    return True


class SemanticModel:
    """Pure-Python structural & dataflow analyzer over a parsed SolidityProgram."""

    def __init__(self, program: SolidityProgram) -> None:
        self.program = program
        self.contracts_by_name: dict[str, ContractDef] = {c.name: c for c in program.contracts}
        self._base_cache: dict[str, list[ContractDef]] = {}
        self._lock_var_cache: dict[str, set[str]] = {}

    def linearized_bases(self, contract_name: str) -> list[ContractDef]:
        if not contract_name or contract_name not in self.contracts_by_name:
            return []
        if contract_name in self._base_cache:
            return self._base_cache[contract_name]
        order: list[ContractDef] = []
        visited: set[str] = set()

        def _visit(name: str) -> None:
            if name in visited or name not in self.contracts_by_name:
                return
            visited.add(name)
            c = self.contracts_by_name[name]
            order.append(c)
            for b in c.bases:
                _visit(b)

        _visit(contract_name)
        self._base_cache[contract_name] = order
        return order

    def all_base_names(self, contract_name: str) -> set[str]:
        names: set[str] = set()
        stack = [contract_name]
        visited: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            c = self.contracts_by_name.get(cur)
            if not c:
                continue
            for b in c.bases:
                names.add(b)
                stack.append(b)
        return names

    def is_upgradeable_contract(self, contract_name: str) -> bool:
        c = self.contracts_by_name.get(contract_name)
        if not c or c.kind != "contract":
            return False
        for b in self.all_base_names(contract_name):
            if b == "Initializable" or b.endswith("Upgradeable"):
                return True
        return False

    def all_state_vars(self, contract_name: str) -> dict[str, StateVar]:
        result: dict[str, StateVar] = {}
        for c in reversed(self.linearized_bases(contract_name)):
            for sv in c.state_vars:
                result[sv.name] = sv
        return result

    def find_modifier(self, contract_name: str, mod_name: str) -> ModifierDef | None:
        for c in self.linearized_bases(contract_name):
            for m in c.modifiers:
                if m.name == mod_name:
                    return m
        return None

    def find_function(self, contract_name: str, fn_name: str) -> FunctionDef | None:
        for c in self.linearized_bases(contract_name):
            for fn in c.functions:
                if fn.name == fn_name:
                    return fn
        for fn in self.program.standalone_functions:
            if fn.name == fn_name:
                return fn
        return None

    def all_constructors(self, contract_name: str) -> list[FunctionDef]:
        ctors: list[FunctionDef] = []
        for c in self.linearized_bases(contract_name):
            ctors.extend(c.constructors)
        return ctors

    def _text_has_auth_check(
        self,
        text: str,
        contract_name: str,
        visited: set[str] | None = None,
        depth: int = 0,
    ) -> bool:
        if _body_has_direct_auth_check(text):
            return True
        if depth >= 4:
            return False
        seen = set() if visited is None else set(visited)
        for m in _INTERNAL_CALL_RE.finditer(text):
            callee = m.group(1)
            if callee in _CALL_BUILTINS or callee in seen:
                continue
            target = self.find_function(contract_name, callee)
            if target and target.visibility in ("internal", "private", ""):
                seen.add(callee)
                if self._text_has_auth_check(target.body, target.contract_name, seen, depth + 1):
                    return True
        return False

    def modifier_is_auth_guard(self, contract_name: str, mod_name: str) -> bool:
        mod = self.find_modifier(contract_name, mod_name)
        if mod is None:
            # External/imported modifier: fall back to recognized standard names.
            return mod_name in _KNOWN_EXTERNAL_AUTH_MODIFIERS
        return self._text_has_auth_check(mod.body, mod.contract_name)

    def has_auth_guard(self, fn: FunctionDef, *, prefix_only: str | None = None) -> bool:
        for mod_name in fn.modifier_names:
            if self.modifier_is_auth_guard(fn.contract_name, mod_name):
                return True
        body_text = fn.body if prefix_only is None else prefix_only
        return self._text_has_auth_check(body_text, fn.contract_name, visited={fn.name})

    def has_auth_guard_reason(self, fn: FunctionDef) -> str:
        for mod_name in fn.modifier_names:
            mod = self.find_modifier(fn.contract_name, mod_name)
            if mod is None and mod_name in _KNOWN_EXTERNAL_AUTH_MODIFIERS:
                return f"imported auth modifier `{mod_name}`"
            if mod is not None and self._text_has_auth_check(mod.body, mod.contract_name):
                return f"verified auth modifier `{mod_name}` (defined in `{mod.contract_name}`)"
        if _body_has_direct_auth_check(fn.body):
            return "inline caller check"
        if self._text_has_auth_check(fn.body, fn.contract_name, visited={fn.name}):
            return "internal auth helper call"
        return ""

    def _find_lock_vars_in_text(self, text: str, state_vars: dict[str, StateVar]) -> set[str]:
        found: set[str] = set()
        for name, sv in state_vars.items():
            if sv.is_constant or sv.is_immutable or sv.is_mapping:
                continue
            esc = re.escape(name)
            # Bool mutex: require(!flag) ... flag = true ... (flag = false)
            if (
                re.search(rf"\brequire\s*\(\s*!\s*{esc}\b|\bif\s*\(\s*{esc}\s*\)\s*\{{?\s*revert\b", text)
                and re.search(rf"\b{esc}\s*=\s*true\b", text)
            ):
                found.add(name)
            # Uint status mutex: require(status != ENTERED) ... status = ENTERED
            elif (
                re.search(
                    rf"\brequire\s*\(\s*{esc}\s*!=\s*[A-Za-z0-9_]+|\bif\s*\(\s*{esc}\s*==\s*[A-Za-z0-9_]+\s*\)\s*\{{?\s*revert\b",
                    text,
                )
                and re.search(rf"\b{esc}\s*=\s*[A-Za-z0-9_]+\b", text)
                and re.search(r"enter|lock|busy|guard|status|reent", name, re.IGNORECASE)
            ):
                found.add(name)
        return found

    def lock_flag_vars(self, contract_name: str) -> set[str]:
        if contract_name in self._lock_var_cache:
            return self._lock_var_cache[contract_name]
        svars = self.all_state_vars(contract_name)
        locks: set[str] = set()
        for c in self.linearized_bases(contract_name):
            for mod in c.modifiers:
                locks.update(self._find_lock_vars_in_text(mod.body, svars))
            for fn in c.functions:
                locks.update(self._find_lock_vars_in_text(fn.body, svars))
        self._lock_var_cache[contract_name] = locks
        return locks

    def has_reentrancy_guard(self, fn: FunctionDef) -> bool:
        svars = self.all_state_vars(fn.contract_name)
        for mod_name in fn.modifier_names:
            if mod_name in _KNOWN_EXTERNAL_REENTRANCY_MODIFIERS:
                return True
            mod = self.find_modifier(fn.contract_name, mod_name)
            if mod is not None:
                if self._find_lock_vars_in_text(mod.body, svars):
                    return True
                # Fallback: modifier named like mutex/reentrancy guard whose body checks a non-mapping state var before _;
                if re.search(r"reent|mutex|guard|lock|nonre", mod_name, re.IGNORECASE) and "_" in mod.body:
                    if re.search(r"\b(?:require|if)\s*\(", mod.body) and re.search(r"=\s*(?:true|false|\w+)", mod.body):
                        return True
        # Inline lock-flag pattern directly inside function body
        if self._find_lock_vars_in_text(fn.body, svars):
            return True
        # Also allow inline `bool locked` pattern even if state var was missed due to visibility syntax
        if (
            re.search(r"\brequire\s*\(\s*!\s*([A-Za-z_$][\w$]*)\b|\bif\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{?\s*revert\b", fn.body)
            and re.search(r"\b(?:locked|inFlight|busy|entered|_locked|_entered)\s*=\s*true\b", fn.body)
        ):
            return True
        return False

    def _stmt_writes_state(
        self,
        stmt: str,
        local_vars: set[str],
        state_vars: dict[str, StateVar],
        lock_vars: set[str],
    ) -> str | None:
        """Return description of state write in stmt if any (ignoring locals & lock unlocks)."""
        stripped = stmt.strip()
        if not stripped or stripped.startswith(("return ", "emit ", "require(", "assert(")):
            return None
        if re.match(r"^(?:if|for|while)\b", stripped):
            # Inspect body block inside control flow for state writes
            brace = stripped.find("{")
            if brace != -1:
                close = _sem_find_matching(stripped, brace)
                if close != -1:
                    for _, _, sub in _split_statements(stripped[brace + 1 : close]):
                        hit = self._stmt_writes_state(sub, local_vars, state_vars, lock_vars)
                        if hit:
                            return hit
            return None
        if _SEM_LOCAL_DECL_RE.match(stripped):
            return None
        if re.match(r"^\(\s*(?:bool|u?int\d*|address|bytes\d*|string)\b", stripped):
            return None
        if _is_local_tuple_assign(stripped, local_vars):
            return None
        if not _SEM_MUTATION_RE.search(stripped):
            return None
        bare = _SEM_LHS_BARE_IDENT_RE.match(stripped)
        if bare:
            lhs = bare.group(1)
            if lhs in local_vars:
                return None
            if lhs in lock_vars and re.search(rf"^{re.escape(lhs)}\s*=\s*(?:false|0|1|_NOT_ENTERED|NOT_ENTERED|UNLOCKED)\s*;", stripped):
                return None
            if lhs in state_vars and (state_vars[lhs].is_constant or state_vars[lhs].is_immutable):
                return None
        return stripped[:80]

    def _stmt_external_calls(self, stmt: str, base_offset: int, code: str) -> list[ExternalCallSite]:
        calls: list[ExternalCallSite] = []
        for m in _EXT_CALL_RE.finditer(stmt):
            target = m.group(1).strip()
            kind = m.group(2)
            # Ignore calls on `super`, `this`, `msg`, `abi`, `address(this)`
            if target in ("super", "msg", "abi", "this", "address(this)"):
                continue
            off = base_offset + m.start()
            calls.append(
                ExternalCallSite(
                    offset=off,
                    line=_sem_line_of(code, off),
                    kind=kind,
                    target=target,
                    raw_text=m.group(0),
                )
            )
        return calls

    def _summarize_helper_effects(
        self,
        fn: FunctionDef,
        visited: set[str],
        depth: int,
    ) -> tuple[ExternalCallSite | None, tuple[int, str, str] | None]:
        """Return (first_external_call, last_state_write(offset, fn_name, expr)) transitively."""
        if depth >= 4 or fn.name in visited:
            return None, None
        visited = visited | {fn.name}
        state_vars = self.all_state_vars(fn.contract_name)
        lock_vars = self.lock_flag_vars(fn.contract_name)
        local_vars = _extract_local_vars_for_fn(fn)
        first_call: ExternalCallSite | None = None
        last_write: tuple[int, str, str] | None = None
        for s_off, _, stmt in _split_statements(fn.body, fn.body_start):
            ext = self._stmt_external_calls(stmt, s_off, self.program.code)
            if ext and first_call is None:
                first_call = ext[0]
            w = self._stmt_writes_state(stmt, local_vars, state_vars, lock_vars)
            if w:
                last_write = (s_off, fn.name, w)
            for cm in _INTERNAL_CALL_RE.finditer(stmt):
                callee_name = cm.group(1)
                if callee_name in _CALL_BUILTINS or callee_name in visited:
                    continue
                callee = self.find_function(fn.contract_name, callee_name)
                if callee and callee.visibility in ("internal", "private", ""):
                    hc, hw = self._summarize_helper_effects(callee, visited, depth + 1)
                    if hc and first_call is None:
                        first_call = ExternalCallSite(
                            offset=s_off,
                            line=_sem_line_of(self.program.code, s_off),
                            kind=hc.kind,
                            target=hc.target,
                            raw_text=f"{callee.name}(...)->{hc.raw_text}",
                        )
                    if hw:
                        last_write = (s_off, callee.name, hw[2])
        return first_call, last_write

    def find_cei_violations(self, fn: FunctionDef) -> list[CeiViolation]:
        """Detect direct and cross-helper Checks-Effects-Interactions violations."""
        if fn.mutability in ("view", "pure") or self.has_reentrancy_guard(fn):
            return []
        state_vars = self.all_state_vars(fn.contract_name)
        lock_vars = self.lock_flag_vars(fn.contract_name)
        local_vars = _extract_local_vars_for_fn(fn)
        stmts = _split_statements(fn.body, fn.body_start)
        violations: list[CeiViolation] = []
        seen_call: ExternalCallSite | None = None
        seen_call_fn: str = fn.name
        seen_cross = False

        for s_off, _, stmt in stmts:
            # 1) Direct external calls inside this statement
            direct_calls = self._stmt_external_calls(stmt, s_off, self.program.code)
            # 2) Direct state write inside this statement
            direct_write = self._stmt_writes_state(stmt, local_vars, state_vars, lock_vars)

            # Check if a prior external call is followed by a write here
            if seen_call is not None and direct_write is not None:
                # Ignore return-bool capture on the same statement as the external call itself
                if not direct_calls or not re.match(r"^(?:bool\s|\([^)]*\)\s*=)", stmt.strip()):
                    violations.append(
                        CeiViolation(
                            fn_name=fn.name,
                            contract_name=fn.contract_name,
                            call_offset=seen_call.offset,
                            call_line=seen_call.line,
                            call_kind=seen_call.kind,
                            call_in_fn=seen_call_fn,
                            write_offset=s_off,
                            write_line=_sem_line_of(self.program.code, s_off),
                            write_in_fn=fn.name,
                            write_expr=direct_write,
                            is_cross_helper=seen_cross,
                        )
                    )
                    break

            if direct_calls and seen_call is None:
                seen_call = direct_calls[0]
                seen_call_fn = fn.name
                seen_cross = False
                continue

            # 3) Internal helper calls inside this statement
            for cm in _INTERNAL_CALL_RE.finditer(stmt):
                callee_name = cm.group(1)
                if callee_name in _CALL_BUILTINS or callee_name == fn.name:
                    continue
                callee = self.find_function(fn.contract_name, callee_name)
                if not callee or callee.visibility not in ("internal", "private", ""):
                    continue
                hc, hw = self._summarize_helper_effects(callee, {fn.name}, 0)
                if seen_call is not None and hw is not None:
                    violations.append(
                        CeiViolation(
                            fn_name=fn.name,
                            contract_name=fn.contract_name,
                            call_offset=seen_call.offset,
                            call_line=seen_call.line,
                            call_kind=seen_call.kind,
                            call_in_fn=seen_call_fn,
                            write_offset=s_off,
                            write_line=_sem_line_of(self.program.code, s_off),
                            write_in_fn=hw[1],
                            write_expr=hw[2],
                            is_cross_helper=True,
                        )
                    )
                    return violations
                if hc is not None and seen_call is None:
                    seen_call = ExternalCallSite(
                        offset=s_off,
                        line=_sem_line_of(self.program.code, s_off),
                        kind=hc.kind,
                        target=hc.target,
                        raw_text=hc.raw_text,
                    )
                    seen_call_fn = callee.name
                    seen_cross = True
                    # Also check if the callee itself has an internal CEI violation
                    inner_viols = self.find_cei_violations(callee)
                    if inner_viols:
                        iv = inner_viols[0]
                        violations.append(
                            CeiViolation(
                                fn_name=fn.name,
                                contract_name=fn.contract_name,
                                call_offset=seen_call.offset,
                                call_line=seen_call.line,
                                call_kind=iv.call_kind,
                                call_in_fn=iv.call_in_fn,
                                write_offset=s_off,
                                write_line=seen_call.line,
                                write_in_fn=iv.write_in_fn,
                                write_expr=iv.write_expr,
                                is_cross_helper=True,
                            )
                        )
                        return violations
        return violations

    def tainted_vars(self, fn: FunctionDef) -> dict[str, str]:
        """Track untrusted function parameters and ABI-decoded/aliased local variables."""
        tainted: dict[str, str] = {p: "param" for p in fn.param_names}
        tainted_addr = set(fn.address_params)
        tainted_bytes = set(fn.bytes_params)
        for m in _ABI_DECODE_ASSIGN_RE.finditer(fn.body):
            src_bytes = m.group(3)
            if src_bytes not in tainted_bytes and src_bytes not in tainted:
                continue
            if m.group(1):
                for item in _split_top_level_args(m.group(1)):
                    nm = re.search(r"\b([A-Za-z_$][\w$]*)\s*$", item)
                    if nm:
                        tainted[nm.group(1)] = "abi_decode"
                        if re.match(r"^\s*address\b", item):
                            tainted_addr.add(nm.group(1))
                        elif re.match(r"^\s*bytes\b", item):
                            tainted_bytes.add(nm.group(1))
            elif m.group(2):
                tainted[m.group(2)] = "abi_decode"
        for m in _SIMPLE_ALIAS_RE.finditer(fn.body):
            dst, src = m.group(1), m.group(2)
            if src in tainted and dst not in tainted:
                tainted[dst] = f"alias:{tainted[src]}"
        return tainted

    def has_one_time_init_guard(self, fn: FunctionDef) -> bool:
        for mod_name in fn.modifier_names:
            if re.fullmatch(r"(?:initializer|reinitializer|onlyInitializing)", mod_name):
                return True
            mod = self.find_modifier(fn.contract_name, mod_name)
            if mod is not None and self._text_has_init_flag(mod.body, fn.contract_name):
                return True
        return self._text_has_init_flag(fn.body, fn.contract_name)

    def _text_has_init_flag(self, text: str, contract_name: str) -> bool:
        svars = self.all_state_vars(contract_name)
        for name, sv in svars.items():
            if sv.is_constant or sv.is_immutable or sv.is_mapping:
                continue
            esc = re.escape(name)
            if re.search(rf"\brequire\s*\(\s*!\s*{esc}\b|\bif\s*\(\s*{esc}\s*\)\s*\{{?\s*revert\b", text):
                if re.search(rf"\b{esc}\s*=\s*true\b", text):
                    return True
        return False

    def has_constructor_init_lock(self, contract_name: str) -> bool:
        for ctor in self.all_constructors(contract_name):
            if re.search(r"(?:^|;|\{)\s*_disableInitializers\s*\(\s*\)\s*;", ctor.body):
                return True
            # Also check if constructor sets an initialization bool flag used by `initialize`
            svars = self.all_state_vars(contract_name)
            for name, sv in svars.items():
                if sv.is_bool and re.search(rf"\b{re.escape(name)}\s*=\s*true\b", ctor.body):
                    return True
        return False

    def is_flashloan_callback(self, fn: FunctionDef) -> bool:
        return bool(_FLASHLOAN_CALLBACK_RE.match(fn.name))

    def flashloan_callback_auth_gaps(self, fn: FunctionDef) -> list[str]:
        """Check flash-loan callbacks for missing caller (lender) and initiator verification."""
        if fn.visibility not in ("external", "public") or fn.mutability in ("view", "pure"):
            return []
        if not self.is_flashloan_callback(fn):
            return []
        gaps: list[str] = []
        # 1) Caller check: msg.sender must be compared to a lender/pool/vault (or checked in mapping/helper)
        has_caller = self.has_auth_guard(fn)
        if not has_caller:
            gaps.append("missing `msg.sender` lender/pool authorization check")
        # 2) Initiator check: if callback accepts `initiator` / `sender` param, verify == address(this)
        init_param = None
        for chunk in _split_top_level_args(fn.params):
            m = re.match(r"^\s*address\s+(initiator|origin|sender|onBehalfOf)\s*$", chunk)
            if m:
                init_param = m.group(1)
                break
        if init_param:
            esc = re.escape(init_param)
            has_init_check = bool(
                re.search(rf"\brequire\s*\([^;]*\b{esc}\s*==\s*address\s*\(\s*this\s*\)", fn.body)
                or re.search(rf"\brequire\s*\([^;]*address\s*\(\s*this\s*\)\s*==\s*{esc}\b", fn.body)
                or re.search(rf"\bif\s*\([^)]*\b{esc}\s*!=\s*address\s*\(\s*this\s*\)[^)]*\)\s*\{{?\s*revert\b", fn.body)
                or re.search(rf"\bif\s*\([^)]*address\s*\(\s*this\s*\)\s*!=\s*{esc}\b[^)]*\)\s*\{{?\s*revert\b", fn.body)
            )
            if not has_init_check:
                gaps.append(f"missing `{init_param} == address(this)` initiator check")
        return gaps

    def has_governance_flash_vote_risk(self, fn: FunctionDef) -> bool:
        """Detect live balanceOf(msg.sender/voter) used as voting weight without snapshot."""
        if fn.visibility not in ("external", "public") or fn.mutability in ("view", "pure"):
            return False
        name_match = bool(_GOV_VOTE_FN_RE.search(fn.name))
        vote_state_match = bool(
            re.search(r"\b(?:forVotes|againstVotes|abstainVotes|proposalVotes|votes|tallies)\s*\[", fn.body)
        )
        if not (name_match or vote_state_match):
            return False
        uses_spot_balance = bool(
            re.search(r"\.\s*balanceOf\s*\(\s*(?:msg\.sender|_msgSender\s*\(\s*\)|voter|account|caller)\s*\)", fn.body)
        )
        uses_snapshot = bool(
            re.search(r"\.\s*(?:getPastVotes|getPriorVotes|balanceOfAt|getPastTotalSupply|checkpoints)\s*\(", fn.body)
        )
        return uses_spot_balance and not uses_snapshot

    def has_strict_balance_equality_offsets(self, fn: FunctionDef) -> list[int]:
        """Return offsets in program.code where strict `address(this).balance ==` is enforced."""
        offsets: list[int] = []
        bal_expr = r"address\s*\(\s*this\s*\)\s*\.\s*balance"
        for m in re.finditer(rf"\b(?:require|assert)\s*\(", fn.body):
            close = _sem_find_matching(fn.body, m.end() - 1, "(", ")")
            if close == -1:
                continue
            cond = fn.body[m.end() : close]
            if re.search(rf"{bal_expr}\s*==|==\s*{bal_expr}", cond):
                offsets.append(fn.body_start + m.start())
        for m in re.finditer(r"\bif\s*\(", fn.body):
            close = _sem_find_matching(fn.body, m.end() - 1, "(", ")")
            if close == -1:
                continue
            cond = fn.body[m.end() : close]
            after = fn.body[close + 1 : close + 120]
            if re.match(r"\s*\{?\s*revert\b", after) and re.search(rf"{bal_expr}\s*!=|!=\s*{bal_expr}", cond):
                offsets.append(fn.body_start + m.start())
        return offsets

    def has_unprotected_slot_upgrade(self, fn: FunctionDef) -> bool:
        """Detect EIP-1967 / implementation slot sstore or upgrade setter without auth."""
        if fn.name == "_authorizeUpgrade" or fn.mutability in ("view", "pure"):
            return False
        writes_impl_slot = bool(
            re.search(r"\bsstore\s*\([^,)]*(?:IMPLEMENTATION|IMPL_SLOT|_IMPLEMENTATION_SLOT|0x360894a1)", fn.body, re.IGNORECASE)
            or (
                _UPGRADE_FN_RE.match(fn.name)
                and re.search(r"\b(?:implementation|logic|impl)\s*=", fn.body, re.IGNORECASE)
            )
            or (
                re.search(r"\bsstore\s*\(", fn.body)
                and _EIP1967_IMPL_SLOT in fn.body.lower()
            )
        )
        if not writes_impl_slot:
            return False
        return not self.has_auth_guard(fn)

    def has_share_inflation_risk(self, fn: FunctionDef) -> bool:
        """Generalized ERC-4626 / vault share conversion missing virtual offset / dead shares."""
        if fn.kind != "function":
            return False
        has_supply = bool(re.search(r"\btotalSupply\s*(?:\(\s*\))?", fn.body))
        has_assets = bool(
            re.search(r"\btotalAssets\s*\(\s*\)", fn.body)
            or re.search(r"\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", fn.body)
        )
        has_div = bool(re.search(r"/|\bmulDiv\s*\(", fn.body))
        if not (has_supply and has_assets and has_div):
            return False
        # Trigger for known vault function names OR any function computing supply/asset ratio directly.
        name_is_vault_math = bool(
            fn.name in ("convertToShares", "_convertToShares", "previewDeposit", "previewMint")
            or re.search(
                r"(?:share|unit|deposit|mint|stake|enter|join|vault|pool|convert|preview)",
                fn.name,
                re.IGNORECASE,
            )
            or re.search(
                r"(?:\btotalSupply\s*(?:\(\s*\))?\s*[/,]|[/,]\s*(?:totalAssets\s*\(\s*\)|bal\b|balance\b|assets\b))",
                fn.body,
            )
        )
        if not name_is_vault_math:
            return False
        # Collect optional local aliases for totalAssets() / balanceOf(address(this))
        # e.g. `uint256 bal = token.balanceOf(address(this));`
        asset_exprs = [r"totalAssets\s*\(\s*\)", r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)"]
        for am in re.finditer(
            r"\b(?:uint\d*\s+)?([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:totalAssets\s*\(\s*\)|balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))",
            fn.body,
        ):
            asset_exprs.append(rf"\b{re.escape(am.group(1))}\b")
        asset_pat = "(?:" + "|".join(asset_exprs) + ")"
        offset_term = r"(?:[1-9]\d*|1e\d+|10\s*\*\*|\w*(?:virtual|offset|dead_shares|min_liquidity)\w*)"
        has_virtual_assets = bool(
            re.search(rf"{asset_pat}\s*\+\s*{offset_term}", fn.body, re.IGNORECASE)
            or re.search(rf"{offset_term}\s*\+\s*{asset_pat}", fn.body, re.IGNORECASE)
        )
        supply_pat = r"totalSupply\s*(?:\(\s*\))?"
        has_virtual_shares = bool(
            re.search(rf"{supply_pat}\s*\+\s*{offset_term}", fn.body, re.IGNORECASE)
            or re.search(rf"{offset_term}\s*\+\s*{supply_pat}", fn.body, re.IGNORECASE)
        )
        has_dead_shares_mint = bool(
            re.search(r"MINIMUM_LIQUIDITY|DEAD_SHARES", fn.body)
            and re.search(r"address\s*\(\s*0\s*\)|0x0*dEaD", fn.body)
        )
        return not ((has_virtual_assets and has_virtual_shares) or has_dead_shares_mint)

    def has_spot_oracle_risk(self, fn: FunctionDef) -> bool:
        """Generalized spot-price / AMM reserve oracle risk without TWAP/Chainlink freshness."""
        # Skip if function calls checked TWAP/observe
        if re.search(r"\.\s*(?:observe|consult|checkedTwap|getTwap|twap)\s*\(", fn.body, re.IGNORECASE):
            return False
        has_reserves = bool(re.search(r"\.\s*(?:getReserves|slot0)\s*\(", fn.body))
        bal_hits = list(re.finditer(r"\.\s*balanceOf\s*\(", fn.body))
        multi_bal = len(bal_hits) >= 2
        if not (has_reserves or multi_bal):
            return False
        has_ratio_math = bool(re.search(r"/|\bmulDiv\s*\(", fn.body))
        if has_reserves and has_ratio_math:
            return True
        # Multi-balance ratios require valuation/pricing context to avoid unrelated accounting FPs.
        valuation_fn = bool(
            re.search(
                r"price|quote|value|collateral|valuation|borrow|liquidat|health|swapRate|exchangeRate|maxDebt|ratio",
                fn.name,
                re.IGNORECASE,
            )
        )
        if not valuation_fn:
            return False
        return bool(re.search(r"/|\bmulDiv\s*\(|\*\s*\w+", fn.body))

