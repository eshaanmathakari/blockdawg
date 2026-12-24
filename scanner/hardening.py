"""Local Solidity review prompts. No compilation, import resolution or network access."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterator


@dataclass(frozen=True)
class Rule:
    title: str
    severity: str
    confidence: str
    category: str
    standard: str
    fix: str
    regression: str


RULES = {
    "SOL-008": Rule(
        "Public initialization lacks a visible one-time guard", "high", "medium",
        "initialization", "CWE-665",
        "Use Initializable.initializer or a versioned reinitializer. Initialize the proxy atomically.",
        "Verify one authorized initialization succeeds and repeating the same version is rejected.",
    ),
    "SOL-009": Rule(
        "Upgradeable implementation has no visible constructor lock", "medium", "medium",
        "initialization", "CWE-665",
        "Call _disableInitializers() in the implementation constructor. Review inherited locks separately.",
        "Check implementation initialization stays disabled and proxy initialization still works.",
    ),
    "SOL-010": Rule(
        "UUPS upgrade authorization needs explicit review", "high", "medium",
        "access-control", "CWE-862",
        "Gate _authorizeUpgrade with a dedicated role or onlyOwner. Verify inherited authorization.",
        "Check approved governance can authorize upgrades and ordinary callers cannot.",
    ),
    "SOL-011": Rule(
        "Raw recovery needs signature and signer validation", "medium", "medium",
        "authentication", "CWE-347",
        "Prefer OpenZeppelin ECDSA.recover with a typed digest. Reject zero and check the intended signer.",
        "Check invalid results and unexpected signers fail closed before any effects.",
    ),
    "SOL-012": Rule(
        "Review domain and nonce handling for signed action", "high", "low",
        "authentication", "CWE-294",
        "Trace inherited helpers and check which fields enter the signed digest. Bind the action to chain and verifying contract with EIP-712, "
        "include a signer-specific nonce and consume it atomically before effects.",
        "Verify the expected domain and signer, nonce advancement and rejection of stale authorizations.",
    ),
    "SOL-013": Rule(
        "Valuation uses an instantaneous pool ratio", "medium", "low",
        "pricing", "CWE-807",
        "Use a validated TWAP with a suitable observation window or an independent trusted feed. "
        "Document liquidity, freshness and deviation bounds.",
        "Check missing observations and out-of-policy deviations cause valuation to stop safely.",
    ),
    "SOL-014": Rule(
        "Feed answer lacks visible positivity or freshness checks", "medium", "medium",
        "pricing", "CWE-20",
        "Require a positive answer, nonzero nonfuture updatedAt and age within the feed heartbeat "
        "before conversion. Verify feed units.",
        "Check zero, negative, future, missing and stale readings are rejected and a recent reading passes.",
    ),
    "SOL-015": Rule(
        "Share conversion needs rounding and initial supply review", "medium", "low",
        "vault-accounting", "CWE-682",
        "Use the audited ERC-4626 conversion with virtual assets and shares or reviewed locked seed "
        "liquidity. Match preview rounding and reject deposits that would mint zero shares.",
        "Compare previews and results at empty, near-empty and small nonzero balances.",
    ),
    "SOL-016": Rule(
        "Transfer source parameter lacks visible caller binding", "high", "medium",
        "access-control", "CWE-639",
        "Bind the debit source to the caller or verify explicit owner authorization for this action, "
        "amount and destination before transferring. Review delegated paths separately.",
        "Check self-service and explicitly authorized transfers work and unrelated sources are rejected.",
    ),
    "SOL-017": Rule(
        "Caller-selected external operation needs authorization review", "high", "medium",
        "access-control", "CWE-862",
        "Restrict the operation to an authorized role and approved targets and selectors. Check success.",
        "Verify role, destination and operation policies independently, including failure handling.",
    ),
}


@dataclass(frozen=True)
class Prompt:
    rule: str
    start: int
    end: int  # exclusive character offset, before computing the inclusive line range


_CONTRACT = re.compile(r"\b(abstract\s+)?contract\s+\w+\b([^{;]*)\{")
_UPGRADE = re.compile(r"\b(?:Initializable|\w*Upgradeable)\b")
_CALLER = r"(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))"
_ROLE = re.compile(r"\b(?:onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyUpgrader|restricted)\b")
_SIG = re.compile(r"\b(ecrecover|ECDSA\s*\.\s*(?:tryRecover|recover)|SignatureChecker\s*\.\s*isValidSignatureNow)\s*\(")
_ROUND = re.compile(r"\(([^();]*)\)\s*=\s*[^;]*?\.\s*latestRoundData\s*\(\s*\)")
_SPOT = re.compile(r"\.\s*(?:getReserves|slot0)\s*\(|\.\s*balanceOf\s*\(")
_TRANSFER = re.compile(r"\.\s*(?:safeTransferFrom|transferFrom)\s*\(\s*(\w+)\s*,")
_FORWARD = re.compile(r"\b(\w+)\s*\.\s*call\s*(?:\{[^{}]*\})?\s*\(\s*(\w+)\s*\)")


def implementation_checks(code: str, matching_brace) -> Iterator[Prompt]:
    for contract in _CONTRACT.finditer(code):
        if contract[1] or not _UPGRADE.search(contract[2]):
            continue
        end = matching_brace(code, contract.end() - 1)
        if end < 0:
            continue
        constructor = re.compile(r"\bconstructor\s*\([^;{}]*\)[^{;]*\{").search(code, contract.end(), end)
        if constructor:
            close = matching_brace(code, constructor.end() - 1)
            if re.search(r"(?:^|;)\s*_disableInitializers\s*\(\s*\)\s*;", code[constructor.end():close]):
                continue
        yield Prompt("SOL-009", contract.start(), contract.end())


def _bound(prefix: str, subject: str) -> bool:
    """Require an enforcing comparison earlier in this function, not a bare mention."""
    for left, right in ((_CALLER, subject), (subject, _CALLER)):
        if re.search(rf"\brequire\s*\(\s*{left}\s*==\s*{right}\s*[,)]", prefix):
            return True
        if re.search(rf"\bif\s*\(\s*{left}\s*!=\s*{right}\s*\)\s*\{{?\s*revert\b", prefix):
            return True
    return False


def _restricted(mods: str, prefix: str) -> bool:
    return bool(_ROLE.search(mods) or _bound(prefix, r"(?:owner(?:\s*\(\s*\))?|admin|governance)")
                or re.search(r"\b(?:_checkRole|_checkOwner)\s*\(|\brequire\s*\(\s*hasRole\s*\(", prefix))


def _typed_nonce(body: str) -> bool:
    domain = re.search(r"\b(?:_hashTypedDataV4|_domainSeparatorV4|DOMAIN_SEPARATOR)\b", body)
    manual = re.search(r"\bblock\s*\.\s*chainid\b", body) and re.search(r"\baddress\s*\(\s*this\s*\)", body)
    consume = re.search(r"\b_useNonce\s*\(|\b_?nonces?\s*\[[^\];]+\]\s*(?:\+\+|\+=\s*1\b)"
                        r"|\+\+\s*_?nonces?\s*\[", body, re.I)
    return bool((domain or manual) and consume)


def _feed_checked(row: re.Match, body: str) -> bool:
    fields = row[1].split(",")
    if len(fields) != 5 or not fields[1].strip() or not fields[3].strip():
        return False
    answer, stamp = (re.escape(fields[i].split()[-1]) for i in (1, 3))
    # Only recognize local guards on this reading, before the next reading or exit.
    tail = re.split(r"\b(?:latestRoundData|return)\b", body[row.end():], 1)[0]
    checks = " ".join(c for c in re.findall(r"\brequire\s*\(([^;]+?)\)\s*;", tail) if "||" not in c)
    rejected = " ".join(c for c in re.findall(r"\bif\s*\(([^;]+?)\)\s*\{?\s*revert\b", tail)
                        if "&&" not in c)
    positive = re.search(rf"\b{answer}\s*>\s*0\b", checks) or re.search(rf"\b{answer}\s*<=\s*0\b", rejected)
    fresh = rf"block\s*\.\s*timestamp\s*-\s*{stamp}\b"
    age = (re.search(fresh + r"\s*<=?\s*\w+", checks) or re.search(fresh + r"\s*>=?\s*\w+", rejected)
           or re.search(rf"\b{stamp}\s*\+\s*\w+\s*>=?\s*block\.timestamp", checks))
    return bool(positive and age)


def function_checks(fm: re.Match, body: str) -> Iterator[Prompt]:
    name, params, mods = fm.groups()
    public = bool(re.search(r"\b(?:public|external)\b", mods))
    readonly = bool(re.search(r"\b(?:view|pure)\b", mods))
    start = fm.end()

    def header(rule):
        return Prompt(rule, fm.start(), start)

    def here(rule, match):
        return Prompt(rule, start + match.start(), start + match.end())

    if (public and not readonly and re.fullmatch(r"(?:re)?initialize(?:V\d+)?", name)
            and not re.search(r"\b(?:initializer|reinitializer)\b", mods)):
        yield header("SOL-008")
    if name == "_authorizeUpgrade" and not _restricted(mods, body):
        yield header("SOL-010")

    recovery = _SIG.search(body)
    for call in _SIG.finditer(body):
        if call[1] == "ecrecover":
            yield here("SOL-011", call)
    if recovery and public and not readonly and not _typed_nonce(body):
        yield here("SOL-012", recovery)

    spot = _SPOT.search(body)
    if (spot and ("balanceOf" not in spot[0] or _SPOT.search(body, spot.end()))
            and re.search(r"price|quote|value|collateral|valuation", name, re.I)
            and re.search(r"/|\bmulDiv\s*\(", body[spot.end():])):
        yield here("SOL-013", spot)

    for row in _ROUND.finditer(body):
        if not _feed_checked(row, body):
            yield here("SOL-014", row)

    if (name in ("convertToShares", "_convertToShares", "previewDeposit", "previewMint")
            and re.search(r"\btotalSupply\s*\(", body) and re.search(r"\btotalAssets\s*\(", body)
            and re.search(r"/|\bmulDiv\s*\(", body)
            and not (re.search(r"totalAssets\s*\(\s*\)\s*\+\s*1\b", body)
                     and re.search(r"totalSupply\s*\(\s*\)\s*\+\s*(?:1\b|10\s*\*\*|virtualShares\b)", body))):
        yield header("SOL-015")

    if not public or readonly:
        return
    addresses = set(re.findall(r"\baddress\s+(?:payable\s+)?(\w+)", params))
    data = set(re.findall(r"\bbytes\s+(?:memory|calldata)\s+(\w+)", params))
    for match in _TRANSFER.finditer(body):
        src, prefix = match[1], body[:match.start()]
        if src in addresses and not _bound(prefix, re.escape(src)) and not _restricted(mods, prefix):
            yield here("SOL-016", match)
    for match in _FORWARD.finditer(body):
        if match[1] in addresses and match[2] in data and not _restricted(mods, body[:match.start()]):
            yield here("SOL-017", match)
