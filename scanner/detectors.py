"""Deterministic defensive static detectors for Solidity and Web3 scripts.

Strictly defensive detection and remediation guidance only — zero exploit
generation or attack payloads.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
from typing import Iterable

from . import hardening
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
    r"\b(?:onlyOwner|onlyAdmin|onlyRole|onlyAuthorized|onlyGovernance|"
    r"onlyMinter|onlyKeeper|onlyController|onlyOperator|onlyGuardian|"
    r"onlyFactory|onlyRouter|onlyPauser|onlyUpgrader|auth|restricted|"
    r"requiresAuth|whenNotPausedAndAuthorized|initializer|reinitializer|"
    r"isOwner|isAdmin)\b"
)
_SENDER_CHECK_RE = re.compile(
    r"(?:"
    r"require\s*\([^;]*\b(?:msg\.sender|_msgSender\s*\(\s*\))\s*(?:==|!=)\s*(?!address\s*\(\s*0\s*\))|"
    r"require\s*\([^;]*(?<!address\(0\))\s*(?:==|!=)\s*(?:msg\.sender|_msgSender\s*\(\s*\))\b|"
    r"if\s*\([^)]*\b(?:msg\.sender|_msgSender\s*\(\s*\))\s*(?:==|!=)\s*(?!address\s*\(\s*0\s*\))[^)]*\)\s*(?:\{[^}]*)?revert\b|"
    r"if\s*\([^)]*(?:==|!=)\s*(?:msg\.sender|_msgSender\s*\(\s*\))[^)]*\)\s*(?:\{[^}]*)?revert\b|"
    r"require\s*\([^;]*\b(?:authorized|isAuthorized|isAdmin|isOwner|isOperator|admins|owners|operators|keepers|minters|guardians|whitelisted|allowlisted|roles)\s*\[[^\]]*\b(?:msg\.sender|_msgSender\s*\(\s*\))\b|"
    r"if\s*\([^)]*!\s*(?:authorized|isAuthorized|isAdmin|isOwner|isOperator|admins|owners|operators|keepers|minters|guardians|whitelisted|allowlisted|roles)\s*\[[^\]]*\b(?:msg\.sender|_msgSender\s*\(\s*\))\b[^)]*\)\s*(?:\{[^}]*)?revert\b|"
    r"\b(?:_checkOwner|_checkRole|hasRole)\s*\("
    r")",
    re.DOTALL,
)
_SELF_BALANCE_CHECK_RE = re.compile(
    r"\b(?:bal|balances|deposits|shares)\s*\[\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*\]\s*>=|"
    r"\brequire\s*\(\s*balances\s*\[\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*\]\s*>="
)
_NONREENTRANT_RE = re.compile(r"\bnonReentrant\b")

_SOL_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+([^;]+);")
_SOL_PINNED_RE = re.compile(r"^=?\d+\.\d+\.\d+$")

_SOL_CONTRACT_RE = re.compile(r"\b(?:contract|library)\s+([A-Za-z_]\w*)\b")
_SOL_FUNC_HEADER_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*([^{;]*)\{"
)
_SOL_LOCAL_DECL_RE = re.compile(
    r"^\s*(?:u?int\d*|bool|address|bytes\d*|string|fixed|ufixed|bytes|mapping\b|[A-Z]\w*)"
    r"(?:\s+(?:memory|storage|calldata|payable))*\s+([A-Za-z_]\w*)\s*(?:=|;)"
)
_SOL_PARAM_NAME_RE = re.compile(r"\b([A-Za-z_]\w*)\s*$")
_SOL_MUTATION_RE = re.compile(
    r"(?:"
    r"(?<![=!<>])=(?![=>])|"
    r"[+\-*/%&|^]=|"
    r"\+\+|--|"
    r"\.(?:push|pop)\s*\(|"
    r"\bdelete\s+"
    r")"
)
_SOL_LHS_BARE_IDENT_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*(?:(?<![=!<>])=(?![=>])|[+\-*/%&|^]=|\+\+|--)"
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


def _collect_local_vars(params: str, body: str, return_clause: str = "") -> set[str]:
    """Collect parameter, named-return, and locally declared variable identifiers."""
    local_vars: set[str] = set()
    for chunk in params.split(","):
        m = _SOL_PARAM_NAME_RE.search(chunk.strip())
        if m:
            local_vars.add(m.group(1))
    ret_match = re.search(r"\breturns\s*\(([^)]*)\)", return_clause)
    if ret_match:
        for chunk in ret_match.group(1).split(","):
            parts = chunk.strip().split()
            if len(parts) >= 2:
                local_vars.add(parts[-1])
    for line in body.splitlines():
        stripped = line.strip()
        dm = _SOL_LOCAL_DECL_RE.match(stripped)
        if dm:
            local_vars.add(dm.group(1))
            continue
        # Tuple destructuring declarations like `(bool ok, bytes memory ret) = ...`
        tm = re.match(r"^\(([^)]+)\)\s*=", stripped)
        if tm:
            for item in tm.group(1).split(","):
                parts = item.strip().split()
                if len(parts) >= 2:
                    local_vars.add(parts[-1])
    return local_vars


def _is_local_tuple_assignment(stripped: str, local_vars: set[str]) -> bool:
    """Return True if a tuple assignment writes only to already-declared local vars."""
    tm = re.match(r"^\(([^)]+)\)\s*=", stripped)
    if not tm:
        return False
    items = [item.strip() for item in tm.group(1).split(",") if item.strip()]
    if not items:
        return False
    for item in items:
        parts = item.split()
        if len(parts) >= 2:
            continue  # inline declaration like `bool ok`
        if parts[0] in local_vars:
            continue
        return False
    return True


def _is_self_scoped_user_mutation(fn_name: str, body: str, local_vars: set[str]) -> bool:
    """Return True when a user deposit/withdraw mutates only msg.sender's own balance slot."""
    lower = fn_name.lower()
    if lower not in ("deposit", "withdraw"):
        return False
    if lower == "withdraw" and not _SELF_BALANCE_CHECK_RE.search(body):
        return False
    saw_self_write = False
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("return ", "emit ", "require(", "assert(", "if ", "for ", "while ")):
            continue
        if _SOL_LOCAL_DECL_RE.match(stripped):
            continue
        if re.match(r"^\(\s*(?:bool|u?int\d*|address|bytes\d*|string)\b", stripped):
            continue
        if _is_local_tuple_assignment(stripped, local_vars):
            continue
        if not _SOL_MUTATION_RE.search(stripped):
            continue
        bare = _SOL_LHS_BARE_IDENT_RE.match(stripped)
        if bare and bare.group(1) in local_vars:
            continue
        if re.match(r"^\s*(?:balances|deposits|shares)\s*\[\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*\]\s*(?:[+\-]=|=)", stripped):
            saw_self_write = True
            continue
        return False
    return saw_self_write


def _has_access_control(header_mods: str, body: str) -> bool:
    if _ACCESS_MODIFIER_RE.search(header_mods):
        return True
    if _SENDER_CHECK_RE.search(body):
        return True
    return False


def _body_mutates_state(body: str, local_vars: set[str] | None = None) -> bool:
    locals_set = local_vars or set()
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("return ", "emit ", "require(", "assert(", "if ", "for ", "while ")):
            continue
        if _SOL_LOCAL_DECL_RE.match(stripped):
            continue
        # Ignore tuple destructuring declarations like `(bool ok, ) = ...`
        if re.match(r"^\(\s*(?:bool|u?int\d*|address|bytes\d*|string)\b", stripped):
            continue
        if _is_local_tuple_assignment(stripped, locals_set):
            continue
        if not _SOL_MUTATION_RE.search(stripped):
            continue
        # Ignore assignments/increments targeting a known local variable
        bare = _SOL_LHS_BARE_IDENT_RE.match(stripped)
        if bare and bare.group(1) in locals_set:
            continue
        return True
    return False


def _extract_solidity_contract_label(source: str) -> str:
    cleaned = _strip_c_comments(source, blank_strings=True)
    match = _SOL_CONTRACT_RE.search(cleaned)
    return match.group(1) if match else ""


_UNIT_KIND = re.compile(r"\b(abstract\s+contract|interface|library|contract)\s+[a-zA-Z_$][\w$]*")


def _floating_pragmas(code: str) -> Iterable[re.Match[str]]:
    """Check deployment units. Input has comments and string contents blanked."""
    kinds = {match[1] for match in _UNIT_KIND.finditer(code)}
    if kinds and "contract" not in kinds:
        return
    for match in _SOL_PRAGMA_RE.finditer(code):
        if not _SOL_PINNED_RE.fullmatch(re.sub(r"\s+", "", match[1])):
            yield match


def _scan_solidity(source: str, file_path: str, source_sha256: str) -> list[Finding]:
    findings: list[Finding] = []
    raw_lines = source.splitlines()
    code = _strip_c_comments(source, blank_strings=True)

    def record(prompt: hardening.Prompt) -> None:
        rule = hardening.RULES[prompt.rule]
        line = _line_of(code, prompt.start)
        last = _line_of(code, prompt.end - 1)
        # Keep line references and bind the evidence to source bytes without
        # copying literal content into a report.
        marker = f"[source omitted, character offsets {prompt.start}:{prompt.end}]"
        findings.append(Finding(
            rule_id=prompt.rule, title=rule.title, category=rule.category,
            confidence=rule.confidence, severity=rule.severity, standard=rule.standard,
            file=file_path, line=line, end_line=last, snippet=marker, remediation=rule.fix,
            evidence_sha256=compute_evidence_sha256(prompt.rule, file_path, line, marker, source_sha256),
        ))

    for prompt in hardening.implementation_checks(code, _find_matching_brace):
        record(prompt)

    # SOL-007: Floating or unpinned pragma
    for m in _floating_pragmas(code):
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

        for prompt in hardening.function_checks(fm, body):
            record(prompt)
        fn_params = fm.group(2)
        local_vars = _collect_local_vars(fn_params, body, modifiers)
        vis_public = bool(re.search(r"\b(?:public|external)\b", modifiers))
        is_readonly = bool(re.search(r"\b(?:view|pure)\b", modifiers))
        guarded = _has_access_control(modifiers, body)

        # SOL-001: Permissionless state-changing function missing access control
        if (
            vis_public
            and not is_readonly
            and not guarded
            and not _is_self_scoped_user_mutation(fn_name, body, local_vars)
            and _body_mutates_state(body, local_vars)
        ):
            severity = "critical" if _SOL_CRITICAL_FUNC_NAMES.search(fn_name) else "high"
            findings.append(
                _make_finding(
                    rule_id="SOL-001",
                    title=f"Review caller restrictions for state-changing function `{fn_name}`",
                    severity=severity,
                    confidence="medium",
                    category="access-control",
                    file=file_path,
                    line=header_line,
                    snippet=_snippet_at(raw_lines, header_line),
                    source_sha256=source_sha256,
                    remediation="Trace inherited modifiers and internal checks before protected writes. If restricted access is intended, enforce it explicitly (e.g., `onlyOwner`, OpenZeppelin `AccessControl`, or a `require(msg.sender == ...)` check).",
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
                if _body_mutates_state(after, local_vars):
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
    r"""["']?\b([A-Za-z_0-9]*(?:private_?key|priv_?key|secret_?key|signing_?key|deployer_?key|wallet_?key|mnemonic|seed_?phrase)\w*)\b["']?"""
    r"""\s*[:=]\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_BARE_ASSIGNED_STRING_RE = re.compile(
    r"""["']?\b([A-Za-z_]\w*)\b["']?\s*[:=]\s*["']([a-z]+(?:\s+[a-z]+){11}|[a-z]+(?:\s+[a-z]+){23})["']"""
)
_BIP39_SIGNAL_WORDS: frozenset[str] = frozenset(
    {
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
        "absurd", "abuse", "access", "accident", "account", "action", "actor", "actual",
        "alpha", "anchor", "apple", "arctic", "arena", "armor", "arrow", "asset",
        "badge", "balance", "banana", "barrel", "battle", "beach", "begin", "beyond",
        "border", "bravo", "bridge", "bright", "broken", "budget", "butter", "carbon",
        "castle", "canvas", "chain", "change", "chaos", "charlie", "check", "circle",
        "claim", "clock", "cloud", "coach", "coffee", "confirm", "copper", "coral",
        "cradle", "craft", "credit", "crystal", "cycle", "damage", "delta", "desert",
        "diamond", "digital", "donor", "dragon", "drift", "eagle", "earth", "echo",
        "elbow", "elder", "ember", "energy", "engine", "escape", "estate", "exact",
        "fabric", "faith", "fiber", "field", "filter", "flame", "flash", "flock",
        "forest", "fossil", "foxtrot", "fresh", "frost", "frozen", "galaxy", "garden",
        "garlic", "ghost", "giant", "glacier", "globe", "glory", "golf", "grace",
        "grain", "grant", "gravity", "guard", "guide", "harbor", "harvest", "hazard",
        "helmet", "hidden", "honor", "hotel", "humble", "hybrid", "india", "inject",
        "island", "ivory", "jacket", "jewel", "judge", "juliet", "jungle", "kilo",
        "kingdom", "ladder", "lantern", "layer", "leader", "legacy", "lemon", "liberty",
        "lima", "logic", "loyal", "lunar", "magic", "magnet", "maple", "marble",
        "matrix", "meadow", "memory", "mercy", "metal", "mike", "mirror", "mobile",
        "model", "monkey", "morning", "motion", "mountain", "museum", "nature", "needle",
        "noble", "november", "ocean", "olive", "onion", "orange", "orbit", "oscar",
        "oxygen", "palace", "panda", "papa", "parent", "patch", "pattern", "peace",
        "pelican", "pepper", "permit", "phrase", "piano", "pilot", "planet", "plasma",
        "pledge", "pocket", "portal", "powder", "prism", "proof", "puzzle", "quantum",
        "quebec", "quiet", "rabbit", "radar", "random", "raven", "reason", "record",
        "refund", "region", "rescue", "reward", "ribbon", "ridge", "river", "robot",
        "rocket", "romeo", "rubber", "saddle", "salmon", "sample", "satoshi", "scale",
        "script", "secret", "secure", "select", "senior", "shadow", "shield", "shift",
        "sierra", "signal", "silent", "silver", "simple", "sketch", "solar", "solid",
        "spark", "sphere", "spider", "spirit", "spring", "square", "stable", "stage",
        "stone", "storm", "sugar", "summer", "sunset", "supply", "surge", "swift",
        "symbol", "system", "table", "tango", "target", "temple", "theory", "thumb",
        "tiger", "timber", "token", "torch", "tower", "trace", "travel", "trend",
        "trophy", "trust", "tunnel", "turtle", "umbrella", "uniform", "unlock", "urban",
        "vacuum", "valley", "vault", "velvet", "verify", "vessel", "victor", "village",
        "violet", "virtual", "vision", "vivid", "voice", "voyage", "wallet", "water",
        "wealth", "whale", "wheat", "wheel", "whiskey", "window", "winter", "wisdom",
        "wizard", "world", "worth", "xray", "yankee", "yellow", "zebra", "zero", "zone",
        "zoo", "zulu",
    }
)
_PROSE_STOPWORDS: frozenset[str] = frozenset(
    {
        "the", "and", "for", "with", "from", "that", "this", "was", "were", "been",
        "has", "have", "does", "did", "will", "would", "could", "should", "not",
        "into", "onto", "must", "please", "error", "failed", "invalid", "expected",
        "missing", "cannot", "without", "because", "therefore", "when", "your",
    }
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


def _is_bare_mnemonic(value: str) -> bool:
    words = value.strip().split()
    if len(words) not in (12, 24):
        return False
    if any(w in _PROSE_STOPWORDS for w in words):
        return False
    if not all(3 <= len(w) <= 10 and w.isascii() and w.isalpha() and w.islower() for w in words):
        return False
    hits = sum(1 for w in words if w in _BIP39_SIGNAL_WORDS)
    threshold = 8 if len(words) == 12 else 14
    return hits >= threshold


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
    secret_lines: set[int] = set()

    # SCR-001: Hardcoded private keys / mnemonics / hex secrets (including quoted keys)
    for m in _SECRET_VAR_RE.finditer(code_no_comments):
        var_name, val = m.group(1), m.group(2)
        if not _is_real_secret_value(var_name, val):
            continue
        line = _line_of(code_no_comments, m.start())
        secret_lines.add(line)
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

    # SCR-001 (heuristic): Bare 12/24-word mnemonic assigned to a non-keyword variable
    for m in _BARE_ASSIGNED_STRING_RE.finditer(code_no_comments):
        line = _line_of(code_no_comments, m.start())
        if line in secret_lines:
            continue
        var_name, val = m.group(1), m.group(2)
        if not _is_bare_mnemonic(val):
            continue
        secret_lines.add(line)
        findings.append(
            _make_finding(
                rule_id="SCR-001",
                title=f"Possible hardcoded BIP-39 mnemonic assigned to `{var_name}`",
                severity="critical",
                confidence="medium",
                category="secrets",
                file=file_path,
                line=line,
                snippet=_redact_secret(_snippet_at(raw_lines, line)),
                source_sha256=source_sha256,
                remediation="Never embed recovery phrases in code; store secrets outside version control and rotate any exposed wallet immediately.",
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
    source = resolved.read_bytes().decode("utf-8")
    return scan_source(source, display)


def _iter_scannable_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        if target.suffix.lower() in SUPPORTED_EXTENSIONS:
            yield target
        return
    def fail(exc: OSError) -> None:
        raise exc

    for directory, dirs, names in os.walk(target, onerror=fail):
        parent = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        if any((parent / d).is_symlink() for d in dirs):
            raise ValueError("Linked directories are not supported")
        for name in sorted(names):
            item = parent / name
            if item.suffix.lower() in SUPPORTED_EXTENSIONS:
                yield item


def scan_path(path: Path | str) -> tuple[list[dict[str, str]], list[Finding]]:
    """Deterministically scan a file or directory tree."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError("Scan target does not exist")
    if target.is_symlink() or not (target.is_file() or target.is_dir()):
        raise ValueError("Expected an ordinary file or directory")
    root = target if target.is_dir() else target.parent
    files_meta: list[dict[str, str]] = []
    all_findings: list[Finding] = []
    size = 0
    for fpath in _iter_scannable_files(target):
        if fpath.is_symlink() or not fpath.is_file():
            raise ValueError("Expected an ordinary source file")
        length = fpath.stat().st_size
        size += length
        if length > 512 * 1024 or size > 8 * 1024 * 1024 or len(files_meta) >= 500:
            raise ValueError("Local review size limit exceeded")
        meta, findings = scan_file(fpath, root=root)
        files_meta.append(meta)
        all_findings.extend(findings)
        if len(all_findings) > 2000:
            raise ValueError("Review exceeds 2,000 findings. Select a smaller directory.")
    return files_meta, all_findings
