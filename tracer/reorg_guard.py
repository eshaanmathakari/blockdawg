"""Deterministic provisional-head reorg tracking and multi-provider failover pool.

Pure Python 3.12 stdlib module designed for real-time first-responder tracing
and offline chaos/fault-injection replay. Does not issue network requests itself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import time
from typing import Any, Callable, Iterable, Mapping, Sequence

try:
    from .networks import NETWORKS
except ImportError:
    from networks import NETWORKS

MODES = ("provisional", "finalized")
DEFAULT_FINALITY_DEPTH = {
    1: 64,      # Ethereum
    56: 15,     # BNB Chain
    42161: 64,  # Arbitrum One
    8453: 64,   # Base
    137: 128,   # Polygon
}
AUTH_STATUSES = frozenset({401, 403})
THROTTLE_STATUSES = frozenset({429, 529})
TRANSIENT_STATUSES = frozenset({500, 502, 503, 504})
_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")


def _norm_hash(value: str, label: str = "hash") -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid {label}: expected string")
    lower = value.lower()
    if not _HASH_RE.fullmatch(lower):
        raise ValueError(f"invalid {label}: {value!r}")
    return lower


def _valid_block(value: int, label: str = "block_number") -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid {label}: {value!r}")
    return value


@dataclass(frozen=True)
class BlockHeader:
    """Canonical block header reference."""

    blockNumber: int
    blockHash: str
    parentHash: str

    def __post_init__(self) -> None:
        _valid_block(self.blockNumber, "blockNumber")
        object.__setattr__(self, "blockHash", _norm_hash(self.blockHash, "blockHash"))
        object.__setattr__(self, "parentHash", _norm_hash(self.parentHash, "parentHash"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "blockNumber": self.blockNumber,
            "blockHash": self.blockHash,
            "parentHash": self.parentHash,
        }


@dataclass(frozen=True)
class ReorgEvent:
    """Structured report of a detected chain reorganization."""

    chainId: int
    mode: str
    reason: str
    previousHead: int | None
    incomingBlock: int
    commonAncestor: int | None
    invalidatedBlocks: tuple[int, ...]
    invalidatedHopIds: tuple[str, ...]
    oldHashes: dict[int, str]
    newHash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chainId": self.chainId,
            "mode": self.mode,
            "reason": self.reason,
            "previousHead": self.previousHead,
            "incomingBlock": self.incomingBlock,
            "commonAncestor": self.commonAncestor,
            "invalidatedBlocks": list(self.invalidatedBlocks),
            "invalidatedHopIds": list(self.invalidatedHopIds),
            "oldHashes": {str(k): v for k, v in sorted(self.oldHashes.items())},
            "newHash": self.newHash,
        }


@dataclass(frozen=True)
class HeaderUpdate:
    """Result of applying a header or branch update to a ReorgTracker."""

    chainId: int
    status: str  # accepted | duplicate | reorg | ignored_finalized | rejected
    header: BlockHeader
    finality: str  # provisional | finalized
    promotedBlocks: tuple[int, ...] = ()
    reorg: ReorgEvent | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "chainId": self.chainId,
            "status": self.status,
            "header": self.header.to_dict(),
            "finality": self.finality,
            "promotedBlocks": list(self.promotedBlocks),
            "reorg": self.reorg.to_dict() if self.reorg else None,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class DivergentHeadEvent:
    """Explicit signal emitted when two providers disagree on a block hash."""

    chainId: int
    blockNumber: int
    hashesByProvider: dict[str, str]
    signal: str = "divergent_head"
    reason: str = "providers returned conflicting block hashes"

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "chainId": self.chainId,
            "blockNumber": self.blockNumber,
            "hashesByProvider": dict(sorted(self.hashesByProvider.items())),
            "reason": self.reason,
        }


class ReorgTracker:
    """Tracks canonical headers, finality promotion, and hop invalidation on reorgs.

    Modes:
      - ``provisional``: blocks are traceable immediately and marked ``provisional``
        until ``head - block >= finality_depth``, when they promote to ``finalized``.
      - ``finalized``: headers are still tracked to measure depth, but only finalized
        blocks pass ``is_traceable()``.
    """

    def __init__(
        self,
        chain_id: int,
        mode: str = "provisional",
        finality_depth: int | None = None,
    ) -> None:
        if type(chain_id) is not int or chain_id not in NETWORKS:
            raise ValueError(f"unsupported chain_id: {chain_id!r}")
        if mode not in MODES:
            raise ValueError(f"unsupported finality mode: {mode!r}")
        depth = DEFAULT_FINALITY_DEPTH[chain_id] if finality_depth is None else finality_depth
        if type(depth) is not int or depth < 1:
            raise ValueError(f"finality_depth must be a positive integer: {depth!r}")

        self.chain_id = chain_id
        self.mode = mode
        self.finality_depth = depth
        self.headers: dict[int, BlockHeader] = {}
        self.finalized_height: int | None = None
        self.hop_blocks: dict[str, int] = {}
        self.blocks_to_hops: dict[int, set[str]] = {}
        self.reorg_history: list[ReorgEvent] = []

    @property
    def head(self) -> int | None:
        return max(self.headers) if self.headers else None

    def finality_of(self, block_number: int) -> str:
        _valid_block(block_number)
        if self.finalized_height is not None and block_number <= self.finalized_height:
            return "finalized"
        return "provisional"

    def is_traceable(self, block_number: int) -> bool:
        if block_number not in self.headers:
            return False
        if self.mode == "finalized":
            return self.finality_of(block_number) == "finalized"
        return True

    def attach_hop(self, hop_id: str, block_number: int) -> str:
        """Bind a trace hop identifier to an observed canonical block."""
        if not isinstance(hop_id, str) or not hop_id:
            raise ValueError("hop_id must be a non-empty string")
        _valid_block(block_number)
        if block_number not in self.headers:
            raise ValueError(f"block {block_number} is not on the canonical chain")
        old_block = self.hop_blocks.get(hop_id)
        if old_block is not None and old_block != block_number:
            self.blocks_to_hops.get(old_block, set()).discard(hop_id)
        self.hop_blocks[hop_id] = block_number
        self.blocks_to_hops.setdefault(block_number, set()).add(hop_id)
        return self.finality_of(block_number)

    def _unwind_from(self, start_block: int) -> tuple[tuple[int, ...], tuple[str, ...], dict[int, str]]:
        removed = sorted(b for b in self.headers if b >= start_block)
        old_hashes: dict[int, str] = {}
        invalidated_hops: set[str] = set()
        for num in removed:
            old_hashes[num] = self.headers.pop(num).blockHash
            hops = self.blocks_to_hops.pop(num, set())
            for hop_id in hops:
                self.hop_blocks.pop(hop_id, None)
                invalidated_hops.add(hop_id)
        return tuple(removed), tuple(sorted(invalidated_hops)), old_hashes

    def _promote_finalized(self) -> tuple[int, ...]:
        current_head = self.head
        if current_head is None:
            return ()
        target = current_head - self.finality_depth
        if target < 0:
            return ()
        previous = -1 if self.finalized_height is None else self.finalized_height
        if target <= previous:
            return ()
        promoted = tuple(sorted(b for b in self.headers if previous < b <= target))
        self.finalized_height = target
        return promoted

    def _make_header(
        self, block_number: int | BlockHeader, block_hash: str | None = None, parent_hash: str | None = None
    ) -> BlockHeader:
        if isinstance(block_number, BlockHeader):
            return block_number
        if block_hash is None or parent_hash is None:
            raise ValueError("block_hash and parent_hash are required")
        return BlockHeader(block_number, block_hash, parent_hash)

    def ingest_header(
        self,
        block_number: int | BlockHeader,
        block_hash: str | None = None,
        parent_hash: str | None = None,
    ) -> HeaderUpdate:
        """Apply a single block header to the canonical chain."""
        header = self._make_header(block_number, block_hash, parent_hash)
        num = header.blockNumber
        prev_head = self.head

        # First header seen on an empty chain.
        if prev_head is None:
            self.headers[num] = header
            promoted = self._promote_finalized()
            return HeaderUpdate(
                chainId=self.chain_id,
                status="accepted",
                header=header,
                finality=self.finality_of(num),
                promotedBlocks=promoted,
            )

        # Duplicate check for already-known canonical block.
        existing = self.headers.get(num)
        if existing is not None:
            if existing == header:
                return HeaderUpdate(
                    chainId=self.chain_id,
                    status="duplicate",
                    header=header,
                    finality=self.finality_of(num),
                )
            if self.finalized_height is not None and num <= self.finalized_height:
                return HeaderUpdate(
                    chainId=self.chain_id,
                    status="ignored_finalized",
                    header=header,
                    finality="finalized",
                    reason="cannot reorg finalized block",
                )
            # Replaced hash at an existing provisional height.
            unwind_start = num
            prev_parent = self.headers.get(num - 1)
            if prev_parent is not None and prev_parent.blockHash == header.parentHash:
                common_ancestor: int | None = num - 1
            elif prev_parent is not None:
                # Immediate parent also disagrees; unwind it too and wait for full branch.
                if self.finalized_height is not None and num - 1 <= self.finalized_height:
                    return HeaderUpdate(
                        chainId=self.chain_id,
                        status="ignored_finalized",
                        header=header,
                        finality="finalized",
                        reason="parent conflicts with finalized block",
                    )
                unwind_start = num - 1
                common_ancestor = None
            else:
                common_ancestor = None

            removed, hops, old_hashes = self._unwind_from(unwind_start)
            if common_ancestor is not None or prev_parent is None:
                self.headers[num] = header
            event = ReorgEvent(
                chainId=self.chain_id,
                mode=self.mode,
                reason="replaced_hash" if common_ancestor is not None or prev_parent is None else "parent_mismatch",
                previousHead=prev_head,
                incomingBlock=num,
                commonAncestor=common_ancestor,
                invalidatedBlocks=removed,
                invalidatedHopIds=hops,
                oldHashes=old_hashes,
                newHash=header.blockHash,
            )
            self.reorg_history.append(event)
            promoted = self._promote_finalized()
            return HeaderUpdate(
                chainId=self.chain_id,
                status="reorg",
                header=header,
                finality=self.finality_of(num),
                promotedBlocks=promoted,
                reorg=event,
            )

        # Normal next-head extension.
        if num == prev_head + 1:
            tip = self.headers[prev_head]
            if tip.blockHash == header.parentHash:
                self.headers[num] = header
                promoted = self._promote_finalized()
                return HeaderUpdate(
                    chainId=self.chain_id,
                    status="accepted",
                    header=header,
                    finality=self.finality_of(num),
                    promotedBlocks=promoted,
                )
            # Parent hash mismatch at the tip: unwind the orphaned tip unless finalized.
            if self.finalized_height is not None and prev_head <= self.finalized_height:
                return HeaderUpdate(
                    chainId=self.chain_id,
                    status="ignored_finalized",
                    header=header,
                    finality="finalized",
                    reason="new tip conflicts with finalized head",
                )
            removed, hops, old_hashes = self._unwind_from(prev_head)
            event = ReorgEvent(
                chainId=self.chain_id,
                mode=self.mode,
                reason="parent_mismatch",
                previousHead=prev_head,
                incomingBlock=num,
                commonAncestor=None,
                invalidatedBlocks=removed,
                invalidatedHopIds=hops,
                oldHashes=old_hashes,
                newHash=header.blockHash,
            )
            self.reorg_history.append(event)
            return HeaderUpdate(
                chainId=self.chain_id,
                status="reorg",
                header=header,
                finality="provisional",
                reorg=event,
                reason="awaiting common ancestor branch",
            )

        # Ancestor backfill immediately below the lowest observed block.
        lowest = min(self.headers)
        if num == lowest - 1 and self.headers[lowest].parentHash == header.blockHash:
            self.headers[num] = header
            return HeaderUpdate(
                chainId=self.chain_id,
                status="accepted",
                header=header,
                finality=self.finality_of(num),
            )

        return HeaderUpdate(
            chainId=self.chain_id,
            status="rejected",
            header=header,
            finality="provisional",
            reason="ancestor_gap",
        )

    def ingest_branch(self, headers: Sequence[BlockHeader]) -> HeaderUpdate:
        """Atomically switch to a contiguous replacement branch anchored on a common ancestor."""
        if not headers:
            raise ValueError("branch headers must be non-empty")
        branch = sorted(
            (h if isinstance(h, BlockHeader) else BlockHeader(**h) for h in headers),
            key=lambda h: h.blockNumber,
        )
        # Validate internal continuity of the incoming branch.
        for prev, curr in zip(branch, branch[1:]):
            if curr.blockNumber != prev.blockNumber + 1:
                raise ValueError(f"non-contiguous branch between {prev.blockNumber} and {curr.blockNumber}")
            if curr.parentHash != prev.blockHash:
                raise ValueError(f"broken parentHash link at block {curr.blockNumber}")

        tip = branch[-1]
        if not self.headers:
            for h in branch:
                self.headers[h.blockNumber] = h
            promoted = self._promote_finalized()
            return HeaderUpdate(
                chainId=self.chain_id,
                status="accepted",
                header=tip,
                finality=self.finality_of(tip.blockNumber),
                promotedBlocks=promoted,
            )

        prev_head = self.head
        # Find the deepest matching header in the branch or via branch[0].parentHash.
        common_ancestor: int | None = None
        for h in reversed(branch):
            existing = self.headers.get(h.blockNumber)
            if existing is not None and existing.blockHash == h.blockHash:
                common_ancestor = h.blockNumber
                break
        if common_ancestor is None:
            parent_num = branch[0].blockNumber - 1
            existing_parent = self.headers.get(parent_num)
            if existing_parent is not None and existing_parent.blockHash == branch[0].parentHash:
                common_ancestor = parent_num

        if common_ancestor is None:
            return HeaderUpdate(
                chainId=self.chain_id,
                status="rejected",
                header=tip,
                finality="provisional",
                reason="no_common_ancestor",
            )

        # If every differing header is strictly above common_ancestor, check finality protection.
        unwind_start = common_ancestor + 1
        if self.finalized_height is not None and unwind_start <= self.finalized_height:
            # Verify whether the branch actually replaces anything at or below finalized_height.
            for h in branch:
                if h.blockNumber <= self.finalized_height:
                    existing = self.headers.get(h.blockNumber)
                    if existing is not None and existing.blockHash != h.blockHash:
                        return HeaderUpdate(
                            chainId=self.chain_id,
                            status="ignored_finalized",
                            header=tip,
                            finality="finalized",
                            reason="branch conflicts with finalized history",
                        )
            return HeaderUpdate(
                chainId=self.chain_id,
                status="ignored_finalized",
                header=tip,
                finality="finalized",
                reason="cannot unwind finalized block",
            )

        # Determine whether any canonical block is actually being replaced.
        has_conflict = any(
            h.blockNumber in self.headers and self.headers[h.blockNumber].blockHash != h.blockHash
            for h in branch
        )
        if not has_conflict and all(
            b <= common_ancestor or b > branch[-1].blockNumber for b in self.headers
        ):
            new_blocks = [h for h in branch if h.blockNumber not in self.headers]
            if not new_blocks:
                return HeaderUpdate(
                    chainId=self.chain_id,
                    status="duplicate",
                    header=tip,
                    finality=self.finality_of(tip.blockNumber),
                )
            for h in new_blocks:
                self.headers[h.blockNumber] = h
            promoted = self._promote_finalized()
            return HeaderUpdate(
                chainId=self.chain_id,
                status="accepted",
                header=tip,
                finality=self.finality_of(tip.blockNumber),
                promotedBlocks=promoted,
            )

        removed, hops, old_hashes = self._unwind_from(unwind_start)
        for h in branch:
            if h.blockNumber >= unwind_start:
                self.headers[h.blockNumber] = h
        event = ReorgEvent(
            chainId=self.chain_id,
            mode=self.mode,
            reason="replaced_hash",
            previousHead=prev_head,
            incomingBlock=tip.blockNumber,
            commonAncestor=common_ancestor,
            invalidatedBlocks=removed,
            invalidatedHopIds=hops,
            oldHashes=old_hashes,
            newHash=tip.blockHash,
        )
        self.reorg_history.append(event)
        promoted = self._promote_finalized()
        return HeaderUpdate(
            chainId=self.chain_id,
            status="reorg",
            header=tip,
            finality=self.finality_of(tip.blockNumber),
            promotedBlocks=promoted,
            reorg=event,
        )

    def canonical_chain_valid(self) -> bool:
        """Verify parentHash continuity across every consecutive canonical header pair."""
        nums = sorted(self.headers)
        for a, b in zip(nums, nums[1:]):
            if b == a + 1 and self.headers[b].parentHash != self.headers[a].blockHash:
                return False
        return True

    def snapshot(self) -> dict[str, Any]:
        return {
            "chainId": self.chain_id,
            "mode": self.mode,
            "finalityDepth": self.finality_depth,
            "head": self.head,
            "finalizedHeight": self.finalized_height,
            "headers": [self.headers[n].to_dict() for n in sorted(self.headers)],
            "hops": dict(sorted(self.hop_blocks.items())),
            "reorgCount": len(self.reorg_history),
        }


@dataclass(frozen=True)
class ProviderEndpoint:
    """Configured RPC or indexer endpoint."""

    name: str
    url: str
    kind: str = "rpc"
    priority: int = 0


@dataclass
class ProviderHealth:
    """Mutable health & cooldown metrics for one endpoint."""

    failures: int = 0
    consecutive_failures: int = 0
    successes: int = 0
    throttled_count: int = 0
    auth_refusals: int = 0
    cooldown_until: float = 0.0
    last_status: int | str | None = None
    last_error: str | None = None

    def to_dict(self, now: float) -> dict[str, Any]:
        return {
            "failures": self.failures,
            "consecutiveFailures": self.consecutive_failures,
            "successes": self.successes,
            "throttledCount": self.throttled_count,
            "authRefusals": self.auth_refusals,
            "coolingDown": now < self.cooldown_until,
            "cooldownRemaining": max(0.0, round(self.cooldown_until - now, 6)),
            "lastStatus": self.last_status,
            "lastError": self.last_error,
        }


class ProviderFailure(Exception):
    """Structured failure raised by a provider call."""

    def __init__(
        self,
        message: str,
        *,
        status: int | str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


class PoolExhaustedError(RuntimeError):
    """Raised when every healthy endpoint in the pool failed or is cooling down."""

    def __init__(self, message: str, summary: dict[str, Any]) -> None:
        super().__init__(message)
        self.summary = summary


class ProviderPool:
    """Failover controller with per-host cooldown/backoff and head-divergence detection."""

    def __init__(
        self,
        endpoints: Sequence[ProviderEndpoint],
        *,
        base_cooldown: float = 2.0,
        auth_cooldown: float = 30.0,
        max_cooldown: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not endpoints:
            raise ValueError("endpoints must be non-empty")
        names = [e.name for e in endpoints]
        if len(names) != len(set(names)):
            raise ValueError("duplicate endpoint names in pool")
        if base_cooldown <= 0 or auth_cooldown <= 0 or max_cooldown < base_cooldown:
            raise ValueError("invalid cooldown settings")

        self.endpoints = tuple(sorted(endpoints, key=lambda e: (e.priority, e.name)))
        self._by_name = {e.name: e for e in self.endpoints}
        self.health = {e.name: ProviderHealth() for e in self.endpoints}
        self.base_cooldown = float(base_cooldown)
        self.auth_cooldown = float(auth_cooldown)
        self.max_cooldown = float(max_cooldown)
        self.clock = clock
        self.divergences: list[DivergentHeadEvent] = []

    def _compute_cooldown(
        self,
        status: int | str | None,
        consecutive_failures: int,
        retry_after: float | None,
    ) -> float:
        exp = max(0, consecutive_failures - 1)
        if status in AUTH_STATUSES:
            delay = min(self.auth_cooldown * (2 ** min(exp, 3)), self.max_cooldown)
        elif status in THROTTLE_STATUSES:
            delay = min(self.base_cooldown * (2 ** min(exp, 5)), self.max_cooldown)
        else:
            delay = min(self.base_cooldown * (2 ** min(exp, 4)), self.max_cooldown)
        if retry_after is not None and retry_after > 0:
            delay = min(max(float(retry_after), delay), self.max_cooldown)
        return delay

    def record_success(self, name: str) -> None:
        state = self.health[name]
        state.successes += 1
        state.consecutive_failures = 0
        state.cooldown_until = 0.0
        state.last_status = 200
        state.last_error = None

    def record_failure(
        self,
        name: str,
        *,
        status: int | str | None = None,
        error: str | None = None,
        retry_after: float | None = None,
    ) -> float:
        """Record a failure and apply bounded cooldown (never permanently bans a host)."""
        state = self.health[name]
        state.failures += 1
        state.consecutive_failures += 1
        state.last_status = status
        state.last_error = error
        if status in AUTH_STATUSES:
            state.auth_refusals += 1
        if status in THROTTLE_STATUSES:
            state.throttled_count += 1
        delay = self._compute_cooldown(status, state.consecutive_failures, retry_after)
        state.cooldown_until = self.clock() + delay
        return delay

    def available_endpoints(self, exclude: Iterable[str] = ()) -> list[ProviderEndpoint]:
        now = self.clock()
        skip = set(exclude)
        return [
            e
            for e in self.endpoints
            if e.name not in skip and now >= self.health[e.name].cooldown_until
        ]

    def select(self, exclude: Iterable[str] = ()) -> ProviderEndpoint | None:
        choices = self.available_endpoints(exclude)
        if not choices:
            return None
        return min(
            choices,
            key=lambda e: (e.priority, self.health[e.name].consecutive_failures, e.name),
        )

    def call(
        self,
        fn: Callable[[ProviderEndpoint], Any],
        *,
        max_attempts: int | None = None,
    ) -> tuple[str, Any]:
        """Execute a request with automatic failover across healthy providers."""
        tried: set[str] = set()
        attempts = 0
        limit = len(self.endpoints) if max_attempts is None else max_attempts
        if limit < 1:
            raise ValueError("max_attempts must be >= 1")

        while attempts < limit:
            endpoint = self.select(exclude=tried)
            if endpoint is None:
                break
            tried.add(endpoint.name)
            attempts += 1
            try:
                result = fn(endpoint)
            except ProviderFailure as exc:
                self.record_failure(
                    endpoint.name,
                    status=exc.status,
                    error=str(exc),
                    retry_after=exc.retry_after,
                )
            except TimeoutError as exc:
                self.record_failure(endpoint.name, status="timeout", error=str(exc) or "timeout")
            except (ConnectionError, EOFError, OSError) as exc:
                self.record_failure(endpoint.name, status="connection_drop", error=str(exc) or "drop")
            else:
                self.record_success(endpoint.name)
                return endpoint.name, result

        raise PoolExhaustedError(
            "no healthy providers available",
            self.health_snapshot(),
        )

    def call_batch(
        self,
        fn: Callable[[ProviderEndpoint, list[dict[str, Any]]], list[dict[str, Any]]],
        requests: Sequence[dict[str, Any]],
    ) -> tuple[list[str], dict[Any, Any], list[dict[str, Any]]]:
        """Execute a JSON-RPC batch, splitting partial errors/drops onto failover providers.

        Returns ``(used_providers, results_by_id, remaining_failed_requests)``.
        """
        pending: dict[Any, dict[str, Any]] = {}
        for req in requests:
            req_id = req["id"]
            if req_id in pending:
                raise ValueError(f"duplicate batch request id: {req_id!r}")
            pending[req_id] = req

        results: dict[Any, Any] = {}
        used_providers: list[str] = []
        tried: set[str] = set()

        while pending:
            endpoint = self.select(exclude=tried)
            if endpoint is None:
                break
            tried.add(endpoint.name)
            batch_payload = list(pending.values())
            try:
                responses = fn(endpoint, batch_payload)
            except ProviderFailure as exc:
                self.record_failure(
                    endpoint.name,
                    status=exc.status,
                    error=str(exc),
                    retry_after=exc.retry_after,
                )
                continue
            except TimeoutError as exc:
                self.record_failure(endpoint.name, status="timeout", error=str(exc) or "timeout")
                continue
            except (ConnectionError, EOFError, OSError) as exc:
                self.record_failure(endpoint.name, status="connection_drop", error=str(exc) or "drop")
                continue

            if not isinstance(responses, list):
                self.record_failure(
                    endpoint.name, status="malformed_batch", error="expected list response"
                )
                continue

            used_providers.append(endpoint.name)
            seen_ok = 0
            item_errors = 0
            for item in responses:
                if not isinstance(item, Mapping) or "id" not in item:
                    item_errors += 1
                    continue
                req_id = item["id"]
                if req_id not in pending:
                    continue
                if "error" in item and item["error"] is not None:
                    item_errors += 1
                    continue
                if "result" in item:
                    results[req_id] = item["result"]
                    pending.pop(req_id, None)
                    seen_ok += 1

            if pending:
                # Partial response or item-level errors: put provider on cooldown and retry missing IDs.
                status: int | str = "partial_batch" if seen_ok > 0 else "batch_error"
                self.record_failure(
                    endpoint.name,
                    status=status,
                    error=f"{len(pending)} unresolved item(s), {item_errors} error item(s)",
                )
            else:
                self.record_success(endpoint.name)

        return used_providers, results, list(pending.values())

    def check_head_consensus(
        self,
        chain_id: int,
        block_number: int,
        observations: Mapping[str, str],
    ) -> DivergentHeadEvent | None:
        """Compare block hashes reported by multiple providers for the same height."""
        if type(chain_id) is not int or chain_id not in NETWORKS:
            raise ValueError(f"unsupported chain_id: {chain_id!r}")
        _valid_block(block_number)
        normalized = {name: _norm_hash(h, f"blockHash({name})") for name, h in observations.items()}
        distinct = set(normalized.values())
        if len(distinct) > 1:
            event = DivergentHeadEvent(
                chainId=chain_id,
                blockNumber=block_number,
                hashesByProvider=normalized,
            )
            self.divergences.append(event)
            return event
        return None

    def health_snapshot(self) -> dict[str, Any]:
        now = self.clock()
        return {
            "providers": {
                e.name: self.health[e.name].to_dict(now) for e in self.endpoints
            },
            "divergences": [d.to_dict() for d in self.divergences],
        }
