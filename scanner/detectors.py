"""Deterministic defensive static detectors for Solidity and Web3 scripts.

Strictly defensive detection and remediation guidance only — zero exploit
generation or attack payloads.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Iterable

from .schema import Finding, compute_evidence_sha256, sha256_hex

SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".sol": "solidity",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".py": "python",
}

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".next",
        "__pycache__",
        "artifacts",
        "build",
        "cache",
        "data",
        "dist",
        "node_modules",
        "venv",
        ".venv",
    }
)

# ---------------------------------------------------------------------------
# Comment/string stripping helpers (preserve line numbers and offsets)
# ---------------------------------------------------------------------------


def _blank_preserving_newlines(text: str) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in text)


def _strip_c_comments(source: str, *, blank_strings: bool = False) -> str:
    """Replace C-style comments (and optionally string literals) with spaces."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                out.append(_blank_preserving_newlines(source[i:]))
                break
            out.append(_blank_preserving_newlines(source[i : end + 2]))
            i = end + 2
        elif ch in ('"', "'"):
            quote = ch
            start = i
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == quote:
                    i += 1
                    break
                i += 1
            chunk = source[start:i]
            out.append(_blank_preserving_newlines(chunk) if blank_strings else chunk)
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_py_comments(source: str) -> str:
    """Replace Python # comments with spaces outside string literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch in ('"', "'"):
            triple = source[i : i + 3]
            if triple in ('"""', "'''"):
                start = i
                i += 3
                while i < n:
                    if source[i] == "\\":
                        i += 2
                        continue
                    if source[i : i + 3] == triple:
                        i += 3
                        break
                    i += 1
                out.append(source[start:i])
            else:
                quote = ch
                start = i
                i += 1
                while i < n:
                    if source[i] == "\\":
                        i += 2
                        continue
                    if source[i] == quote:
                        i += 1
                        break
                    if source[i] == "\n":
                        break
                    i += 1
                out.append(source[start:i])
        elif ch == "#":
            end = source.find("\n", i)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, max(0, index)) + 1


def _snippet_at(raw_lines: list[str], line: int, max_len: int = 160) -> str:
    if 1 <= line <= len(raw_lines):
        s = raw_lines[line - 1].strip()
        if len(s) > max_len:
            return s[: max_len - 3] + "..."
        return s
    return ""


def _redact_secret(snippet: str) -> str:
    """Mask long hex strings or quoted secret values in snippets."""
    def _mask_hex(m: re.Match[str]) -> str:
        val = m.group(0)
        return f"{val[:6]}...{val[-4:]}"

    redacted = re.sub(r"\b0x[0-9a-fA-F]{16,}\b", _mask_hex, snippet)
    redacted = re.sub(
        r"""(["'])([A-Za-z0-9+/=_\- ]{12,})\1""",
        lambda m: f"{m.group(1)}<redacted>{m.group(1)}",
        redacted,
    )
    return redacted


def _make_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    category: str,
    file: str,
    line: int,
    snippet: str,
    source_sha256: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        category=category,
        file=file,
        line=line,
        snippet=snippet,
        evidence_sha256=compute_evidence_sha256(rule_id, file, line, snippet, source_sha256),
        remediation=remediation,
    )


# ---------------------------------------------------------------------------
# Solidity parsing & defensive detectors
# ---------------------------------------------------------------------------

_ACCESS_MODIFIER_RE = re.compile(
    r"\b(?:only[A-Z]\w*|auth|requiresAuth|whenNotPausedAndAuthorized|"
    r"initializer|reinitializer|isOwner|isAdmin)\b"
)
_SENDER_CHECK_RE = re.compile(
    r"(?:require\s*\([^;]*\b(?:msg\.sender|_msgSender\s*\(\s*\))\b|"
    r"if\s*\([^)]*\b(?:msg\.sender|_msgSender\s*\(\s*\))\b[^)]*\)\s*(?:\{[^}]*)?revert\b|"
    r"\b(?:_checkOwner|_checkRole|hasRole)\s*\()",
    re.DOTALL,
)
_NONREENTRANT_RE = re.compile(r"\bnonReentrant\b")

_SOL_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+([^;]+);")
_SOL_PINNED_RE = re.compile(r"^\d+\.\d+\.\d+$")

_SOL_CONTRACT_RE = re.compile(r"\b(?:contract|library)\s+([A-Za-z_]\w*)\b")
_SOL_FUNC_HEADER_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*([^{;]*)\{"
)
_SOL_LOCAL_DECL_RE = re.compile(
    r"^\s*(?:u?int\d*|bool|address|bytes\d*|string|fixed|ufixed|bytes|mapping\b|[A-Z]\w*)"
    r"(?:\s+(?:memory|storage|calldata|payable))*\s+[A-Za-z_]\w*\s*="
)
_SOL_MUTATION_RE = re.compile(
    r"(?:"
    r"(?<![=!<>])=(?![=>])|"
    r"[+\-*/%&|^]=|"
    r"\+\+|--|"
    r"\.(?:push|pop)\s*\(|"
    r"\bdelete\s+"
    r")"
)
_SOL_CRITICAL_FUNC_NAMES = re.compile(
    r"(?:withdraw|drain|sweep|mint|burn|pause|unpause|setowner|transferownership|"
    r"upgradeto|initialize|setadmin|grantrole|revokerole|rescue|emergency|destroy|kill)",
    re.IGNORECASE,
)
_SOL_CONST_VAR_RE = re.compile(
    r"\b(?:address|contract)\b[^;]*\b(?:constant|immutable)\b[^;=]*\b([A-Za-z_]\w*)\s*[,;=]"
)
_SOL_TX_ORIGIN_RE = re.compile(
    r"(?:require\s*\([^;]*\btx\.origin\b|"
    r"assert\s*\([^;]*\btx\.origin\b|"
    r"if\s*\([^)]*\btx\.origin\b|"
    r"\btx\.origin\s*(?:==|!=)|"
    r"(?:==|!=)\s*tx\.origin\b)",
    re.DOTALL,
)
_SOL_LOW_LEVEL_CALL_RE = re.compile(
    r"(?:payable\s*\([^)]*\)|[A-Za-z_]\w*(?:\s*\([^)]*\))?(?:\s*\.\s*[A-Za-z_]\w*)*)"
    r"\s*\.\s*(call|send|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\("
)
_SOL_EXTERNAL_TRANSFER_RE = re.compile(
    r"\.\s*(?:call|send|transfer)\s*(?:\{[^}]*\})?\s*\("
)
_SOL_SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
_SOL_DELEGATECALL_RE = re.compile(
    r"(?:(?:address|payable)\s*\(\s*([^()]+(?:\([^()]*\)[^()]*)*)\s*\)|"
    r"\(\s*([^()]+(?:\([^()]*\)[^()]*)*)\s*\)|"
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*))"
    r"\s*\.\s*delegatecall\s*(?:\{[^}]*\})?\s*\("
)


def _find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _has_access_control(header_mods: str, body: str) -> bool:
    if _ACCESS_MODIFIER_RE.search(header_mods):
        return True
    if _SENDER_CHECK_RE.search(body):
        return True
    return False


def _body_mutates_state(body: str) -> bool:
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("return ", "emit ", "require(", "assert(", "if ", "for ", "while ")):
            continue
        if _SOL_LOCAL_DECL_RE.match(stripped):
            continue
        # Ignore tuple destructuring declarations like `(bool ok, ) = ...`
        if re.match(r"^\(\s*(?:bool|u?int\d*|address|bytes\d*|string)\b", stripped):
            continue
        # Ignore pure comparison lines
        if _SOL_MUTATION_RE.search(stripped):
            return True
    return False


def _extract_solidity_contract_label(source: str) -> str:
    cleaned = _strip_c_comments(source, blank_strings=True)
    match = _SOL_CONTRACT_RE.search(cleaned)
    return match.group(1) if match else ""


def _scan_solidity(source: str, file_path: str, source_sha256: str) -> list[Finding]:
    findings: list[Finding] = []
    raw_lines = source.splitlines()
    code = _strip_c_comments(source, blank_strings=True)

    # SOL-007: Floating or unpinned pragma
    for m in _SOL_PRAGMA_RE.finditer(code):
        version_spec = m.group(1).strip()
        compact = re.sub(r"\s+", "", version_spec)
        if not _SOL_PINNED_RE.match(compact):
            line = _line_of(code, m.start())
            findings.append(
                _make_finding(
                    rule_id="SOL-007",
                    title="Floating or unpinned Solidity compiler pragma",
                    severity="low",
                    confidence="high",
                    category="compiler-hygiene",
                    file=file_path,
                    line=line,
                    snippet=_snippet_at(raw_lines, line),
                    source_sha256=source_sha256,
                    remediation="Pin the pragma to an exact audited compiler version (e.g., `pragma solidity 0.8.24;`) to ensure reproducible builds.",
                )
            )

    # Collect constant/immutable address variables for delegatecall heuristic
    const_targets: set[str] = set()
    for m in _SOL_CONST_VAR_RE.finditer(code):
        const_targets.add(m.group(1))

    # SOL-002: tx.origin authentication
    for m in _SOL_TX_ORIGIN_RE.finditer(code):
        line = _line_of(code, m.start())
        findings.append(
            _make_finding(
                rule_id="SOL-002",
                title="tx.origin used for authorization",
                severity="high",
                confidence="high",
                category="authentication",
                file=file_path,
                line=line,
                snippet=_snippet_at(raw_lines, line),
                source_sha256=source_sha256,
                remediation="Replace `tx.origin` authorization checks with `msg.sender` (or role-based access control).",
            )
        )

    # Walk function definitions
    for fm in _SOL_FUNC_HEADER_RE.finditer(code):
        fn_name = fm.group(1)
        modifiers = fm.group(3)
        open_idx = fm.end() - 1
        close_idx = _find_matching_brace(code, open_idx)
        if close_idx == -1:
            continue
        body = code[open_idx + 1 : close_idx]
        body_start_line = _line_of(code, open_idx)
        header_line = _line_of(code, fm.start())

        vis_public = bool(re.search(r"\b(?:public|external)\b", modifiers))
        is_readonly = bool(re.search(r"\b(?:view|pure)\b", modifiers))
        guarded = _has_access_control(modifiers, body)

        # SOL-001: Permissionless state-changing function missing access control
        if vis_public and not is_readonly and not guarded and _body_mutates_state(body):
            severity = "critical" if _SOL_CRITICAL_FUNC_NAMES.search(fn_name) else "high"
            findings.append(
                _make_finding(
                    rule_id="SOL-001",
                    title=f"Permissionless state-changing function `{fn_name}` lacks access control",
                    severity=severity,
                    confidence="medium",
                    category="access-control",
                    file=file_path,
                    line=header_line,
                    snippet=_snippet_at(raw_lines, header_line),
                    source_sha256=source_sha256,
                    remediation="Restrict state-mutating external/public functions with explicit access control (e.g., `onlyOwner`, OpenZeppelin `AccessControl`, or a `require(msg.sender == ...)` check).",
                )
            )

        # SOL-006: Unprotected selfdestruct / suicide
        for sm in _SOL_SELFDESTRUCT_RE.finditer(body):
            if not guarded:
                line = body_start_line + body.count("\n", 0, sm.start())
                findings.append(
                    _make_finding(
                        rule_id="SOL-006",
                        title=f"Unprotected `selfdestruct` in function `{fn_name}`",
                        severity="critical",
                        confidence="high",
                        category="selfdestruct",
                        file=file_path,
                        line=line,
                        snippet=_snippet_at(raw_lines, line),
                        source_sha256=source_sha256,
                        remediation="Remove `selfdestruct` (deprecated under EIP-6780) or strictly gate it behind multi-sig/timelock access control.",
                    )
                )

        # SOL-005: delegatecall to non-constant/unvalidated target
        for dm in _SOL_DELEGATECALL_RE.finditer(body):
            target = (dm.group(1) or dm.group(2) or dm.group(3)).strip()
            if target in const_targets:
                continue
            allowlist_checked = bool(
                re.search(
                    rf"\b(?:require|if)\s*\([^;)]*\b{re.escape(target)}\b",
                    body[: dm.start()],
                )
            )
            if not allowlist_checked:
                line = body_start_line + body.count("\n", 0, dm.start())
                findings.append(
                    _make_finding(
                        rule_id="SOL-005",
                        title=f"`delegatecall` to non-constant/unvalidated target `{target}`",
                        severity="critical",
                        confidence="high",
                        category="delegatecall",
                        file=file_path,
                        line=line,
                        snippet=_snippet_at(raw_lines, line),
                        source_sha256=source_sha256,
                        remediation="Only `delegatecall` immutable/audited implementation addresses validated via an explicit allowlist and access control.",
                    )
                )

        # SOL-003: Unchecked low-level call / send / delegatecall return value
        for cm in _SOL_LOW_LEVEL_CALL_RE.finditer(body):
            method = cm.group(1)
            # Inspect the enclosing statement prefix on the same line/statement
            stmt_start = max(body.rfind(";", 0, cm.start()), body.rfind("{", 0, cm.start())) + 1
            prefix = body[stmt_start : cm.start()].strip()
            line = body_start_line + body.count("\n", 0, cm.start())
            if re.search(r"(?:^|\b)(?:require|assert|if|return)\b\s*\(?$", prefix):
                continue
            if prefix.endswith(("!", "=")):
                # Check if tuple/bool assigned and never referenced later
                assign_m = re.search(r"(?:bool\s+([A-Za-z_]\w*)|\(\s*bool\s+([A-Za-z_]\w*)\s*,)", prefix)
                if assign_m:
                    var = assign_m.group(1) or assign_m.group(2)
                    stmt_end = body.find(";", cm.end())
                    after = body[stmt_end + 1 :] if stmt_end != -1 else ""
                    if var and re.search(rf"\b{re.escape(var)}\b", after):
                        continue
                    findings.append(
                        _make_finding(
                            rule_id="SOL-003",
                            title=f"Low-level `.{method}()` return flag `{var}` appears unused",
                            severity="medium",
                            confidence="medium",
                            category="error-handling",
                            file=file_path,
                            line=line,
                            snippet=_snippet_at(raw_lines, line),
                            source_sha256=source_sha256,
                            remediation="Explicitly check the boolean return value (e.g., `if (!ok) revert CallFailed();`) after every low-level call.",
                        )
                    )
                continue
            findings.append(
                _make_finding(
                    rule_id="SOL-003",
                    title=f"Unchecked low-level `.{method}()` return value",
                    severity="medium",
                    confidence="high",
                    category="error-handling",
                    file=file_path,
                    line=line,
                    snippet=_snippet_at(raw_lines, line),
                    source_sha256=source_sha256,
                    remediation="Capture and check the boolean return value from low-level calls/sends and revert on failure.",
                )
            )

        # SOL-004: External call before state update (reentrancy risk pattern)
        if not _NONREENTRANT_RE.search(modifiers):
            call_match = _SOL_EXTERNAL_TRANSFER_RE.search(body)
            if call_match:
                stmt_end = body.find(";", call_match.end())
                after = body[stmt_end + 1 :] if stmt_end != -1 else ""
                if _body_mutates_state(after):
                    line = body_start_line + body.count("\n", 0, call_match.start())
                    findings.append(
                        _make_finding(
                            rule_id="SOL-004",
                            title=f"External call before state update in `{fn_name}` (reentrancy risk)",
                            severity="high",
                            confidence="medium",
                            category="reentrancy",
                            file=file_path,
                            line=line,
                            snippet=_snippet_at(raw_lines, line),
                            source_sha256=source_sha256,
                            remediation="Follow Checks-Effects-Interactions: update all state variables before making external calls, and consider a `nonReentrant` guard.",
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Web3 JS / TS / Python script defensive detectors
# ---------------------------------------------------------------------------

_SECRET_VAR_RE = re.compile(
    r"""\b([A-Za-z_0-9]*(?:private_?key|priv_?key|secret_?key|signing_?key|deployer_?key|wallet_?key|mnemonic|seed_?phrase)\w*)\b"""
    r"""\s*[:=]\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_HEX_KEY_LITERAL_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_MNEMONIC_WORDS_RE = re.compile(r"^[a-z]+(?:\s+[a-z]+){11}(?:\s+[a-z]+){0,12}$")
_PLACEHOLDER_RE = re.compile(
    r"^(?:your[_-]|change[_-]?me|example|placeholder|redacted|xxx+|<.*>|\$\{.*\}|0x0{64})$",
    re.IGNORECASE,
)
_JS_TLS_FALSE_RE = re.compile(
    r"\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"
)
_UNLIMITED_APPROVE_RE = re.compile(
    r"\.approve\s*\([^,]+,\s*("
    r"(?:ethers\.(?:constants\.)?)?MaxUint256|"
    r"maxUint256|MAX_UINT256|"
    r"2n?\s*\*\*\s*256n?\s*-\s*1n?|"
    r"\(\s*1\s*<<\s*256\s*\)\s*-\s*1|"
    r"0x[fF]{64}|"
    r"115792089237316195423570985008687907853269984665640564039457584007913129639935"
    r")",
    re.MULTILINE,
)


def _is_real_secret_value(var_name: str, value: str) -> bool:
    val = value.strip()
    if not val or _PLACEHOLDER_RE.match(val):
        return False
    lower_name = var_name.lower()
    if "mnemonic" in lower_name or "seed_phrase" in lower_name or "seedphrase" in lower_name:
        return bool(_MNEMONIC_WORDS_RE.match(val))
    if _HEX_KEY_LITERAL_RE.match(val):
        return True
    # Catch non-trivial hardcoded secret strings (avoid short env var names/labels)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", val) and val.isupper():
        return False
    return len(val) >= 32 and bool(re.search(r"[0-9]", val))


def _scan_secrets_and_approvals(
    source: str,
    code_no_comments: str,
    file_path: str,
    source_sha256: str,
) -> list[Finding]:
    findings: list[Finding] = []
    raw_lines = source.splitlines()

    # SCR-001: Hardcoded private keys / mnemonics / hex secrets
    for m in _SECRET_VAR_RE.finditer(code_no_comments):
        var_name, val = m.group(1), m.group(2)
        if not _is_real_secret_value(var_name, val):
            continue
        line = _line_of(code_no_comments, m.start())
        findings.append(
            _make_finding(
                rule_id="SCR-001",
                title=f"Hardcoded secret material assigned to `{var_name}`",
                severity="critical",
                confidence="high",
                category="secrets",
                file=file_path,
                line=line,
                snippet=_redact_secret(_snippet_at(raw_lines, line)),
                source_sha256=source_sha256,
                remediation="Remove hardcoded keys/mnemonics from source control immediately, rotate affected credentials, and load secrets from a KMS/hardware signer or secret manager.",
            )
        )

    # SCR-003: Unlimited ERC-20 approve(MAX_UINT256)
    for m in _UNLIMITED_APPROVE_RE.finditer(code_no_comments):
        line = _line_of(code_no_comments, m.start())
        findings.append(
            _make_finding(
                rule_id="SCR-003",
                title="Unpinned unlimited ERC-20 `approve(MAX_UINT256)` allowance",
                severity="high",
                confidence="high",
                category="token-approval",
                file=file_path,
                line=line,
                snippet=_snippet_at(raw_lines, line),
                source_sha256=source_sha256,
                remediation="Approve only the exact required transfer amount (or use Permit2 / time-bounded allowances) and revoke unused approvals after execution.",
            )
        )

    return findings


def _scan_js_ts(source: str, file_path: str, source_sha256: str) -> list[Finding]:
    code = _strip_c_comments(source, blank_strings=False)
    findings = _scan_secrets_and_approvals(source, code, file_path, source_sha256)
    raw_lines = source.splitlines()

    # SCR-002: Disabled TLS verification
    for m in _JS_TLS_FALSE_RE.finditer(code):
        line = _line_of(code, m.start())
        findings.append(
            _make_finding(
                rule_id="SCR-002",
                title="Disabled TLS certificate verification",
                severity="high",
                confidence="high",
                category="transport-security",
                file=file_path,
                line=line,
                snippet=_snippet_at(raw_lines, line),
                source_sha256=source_sha256,
                remediation="Keep TLS certificate verification enabled; configure a trusted CA bundle instead of disabling verification.",
            )
        )

    return findings


def _scan_python(source: str, file_path: str, source_sha256: str) -> list[Finding]:
    code = _strip_py_comments(source)
    findings = _scan_secrets_and_approvals(source, code, file_path, source_sha256)
    raw_lines = source.splitlines()

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    line = node.lineno
                    findings.append(
                        _make_finding(
                            rule_id="SCR-002",
                            title="Disabled TLS certificate verification (`verify=False`)",
                            severity="high",
                            confidence="high",
                            category="transport-security",
                            file=file_path,
                            line=line,
                            snippet=_snippet_at(raw_lines, line),
                            source_sha256=source_sha256,
                            remediation="Remove `verify=False` and pass a valid CA bundle path if connecting to a private TLS endpoint.",
                        )
                    )
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "_create_unverified_context"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "ssl"
            ):
                line = node.lineno
                findings.append(
                    _make_finding(
                        rule_id="SCR-002",
                        title="Unverified SSL context created (`ssl._create_unverified_context`)",
                        severity="high",
                        confidence="high",
                        category="transport-security",
                        file=file_path,
                        line=line,
                        snippet=_snippet_at(raw_lines, line),
                        source_sha256=source_sha256,
                        remediation="Use `ssl.create_default_context()` to enforce TLS certificate and hostname verification.",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def scan_source(source: str, file_path: str, language: str | None = None) -> tuple[dict[str, str], list[Finding]]:
    """Scan an in-memory source string and return (file_meta, findings)."""
    suffix = Path(file_path).suffix.lower()
    lang = language or SUPPORTED_EXTENSIONS.get(suffix)
    if not lang:
        raise ValueError(f"Unsupported file extension for scanning: {file_path}")
    source_sha = sha256_hex(source)
    label = _extract_solidity_contract_label(source) if lang == "solidity" else ""
    meta = {"path": file_path, "sha256": source_sha, "language": lang, "label": label}

    if lang == "solidity":
        findings = _scan_solidity(source, file_path, source_sha)
    elif lang in ("javascript", "typescript"):
        findings = _scan_js_ts(source, file_path, source_sha)
    elif lang == "python":
        findings = _scan_python(source, file_path, source_sha)
    else:
        findings = []
    return meta, findings


def scan_file(path: Path, *, root: Path | None = None) -> tuple[dict[str, str], list[Finding]]:
    """Read and scan a single file using deterministic relative POSIX paths."""
    resolved = path.resolve()
    display = resolved.relative_to(root.resolve()).as_posix() if root else path.as_posix()
    source = resolved.read_text(encoding="utf-8", errors="replace")
    return scan_source(source, display)


def _iter_scannable_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        if target.suffix.lower() in SUPPORTED_EXTENSIONS:
            yield target
        return
    for item in sorted(target.rglob("*")):
        if not item.is_file():
            continue
        if any(part in IGNORED_DIRS for part in item.relative_to(target).parts):
            continue
        if item.suffix.lower() in SUPPORTED_EXTENSIONS:
            yield item


def scan_path(path: Path | str) -> tuple[list[dict[str, str]], list[Finding]]:
    """Deterministically scan a file or directory tree."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")
    root = target if target.is_dir() else target.parent
    files_meta: list[dict[str, str]] = []
    all_findings: list[Finding] = []
    for fpath in _iter_scannable_files(target):
        meta, findings = scan_file(fpath, root=root)
        files_meta.append(meta)
        all_findings.extend(findings)
    return files_meta, all_findings
