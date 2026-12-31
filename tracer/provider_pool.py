"""Read-only provider registry and process-wide bounded admission control."""

import os
import random
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from .networks import NETWORKS, hosts

ENV = {1: "ETH", 42161: "ARB", 8453: "BASE", 137: "POLYGON", 56: "BSC"}
ALCHEMY = {1: "eth", 42161: "arb", 8453: "base", 137: "polygon", 56: "bnb"}
SCOUT = {1: "eth", 8453: "base", 42161: "arbitrum", 137: "polygon"}


class Gap(Exception):
    """Stable public reason code, never an underlying HTTP exception."""


@dataclass(frozen=True)
class Provider:
    chain_id: int
    kind: str
    provider: str
    url: str = field(repr=False, compare=False)
    mode: str = "keyless"

    def public(self):
        return dict(
            chain_id=self.chain_id,
            provider=self.provider,
            kind=self.kind,
            mode=self.mode,
        )


def providers(c, kind):
    h = hosts(c)
    key = os.getenv("ALCHEMY_API_KEY")
    alchemy = f"https://{ALCHEMY[c]}-mainnet.g.alchemy.com/v2/{key}"
    if kind == "indexer":
        yield Provider(c, kind, "routescan", h["Routescan"])
        # chains.blockscout.com/api/chains has no hosted BNB mainnet explorer.
        if c in SCOUT:
            yield Provider(
                c, kind, "blockscout", f"https://{SCOUT[c]}.blockscout.com/api"
            )
        if os.getenv("ETHERSCAN_API_KEY"):
            yield Provider(
                c, kind, "etherscan", "https://api.etherscan.io/v2/api", "keyed"
            )
        if key:
            yield Provider(c, kind, "alchemy_transfers", alchemy, "keyed")
    elif kind == "rpc":
        custom = os.getenv("BLOCKDAWG_RPC_" + ENV[c]) or os.getenv(f"BLOCKDAWG_RPC_{c}")
        if custom:
            yield Provider(c, kind, "configured", custom, "keyed")
        if key:
            yield Provider(c, kind, "alchemy", alchemy, "keyed")
        yield Provider(c, kind, "drpc", h["dRPC"])
        yield Provider(c, kind, "publicnode", h["PublicNode"])
        if c == 42161:
            yield Provider(c, kind, "arbitrum", "https://arb1.arbitrum.io/rpc")
        if c == 8453:
            yield Provider(c, kind, "base", "https://mainnet.base.org")
        if c == 137:
            yield Provider(c, kind, "tenderly", "https://polygon.gateway.tenderly.co")
        if c == 56:
            yield Provider(c, kind, "bsc", h["BSC"])
    else:
        raise ValueError("unknown provider kind")


@dataclass
class _Circuit:
    updated: float
    tokens: float
    requests: int = 0
    errors: int = 0
    blocked_until: float = 0
    opened: bool = False
    probing: bool = False
    failures: deque = field(default_factory=deque)

    def state(self, now):
        if not self.opened:
            return "closed"
        return "open" if now < self.blocked_until else "half_open"


class ProviderPool:
    """One token bucket and failure window per chain/provider, shared by jobs and watches.

    Never sleep under the lock or occupy a worker through a long rate-limit ban.
    Half-open circuits admit one probe. The caller debits actual HTTP requests only.
    """

    def __init__(
        self,
        clock=time.monotonic,
        jitter=random.random,
        rate=5,
        burst=10,
        threshold=3,
        window=60,
        cooldown=30,
    ):
        self.clock, self.jitter = clock, jitter
        self.rate, self.burst = rate, burst
        self.threshold, self.window, self.cooldown = threshold, window, cooldown
        self._lock = threading.Lock()
        self._stats = {}

    def _get(self, p, now):
        # Do not retain URLs or old credentials, even in the private stats table.
        key = (p.chain_id, p.kind, p.provider, p.mode)
        return self._stats.setdefault(key, _Circuit(now, self.burst))

    def acquire(self, p):
        with self._lock:
            now = self.clock()
            s = self._get(p, now)
            if s.probing or now < s.blocked_until:
                raise Gap("circuit_open" if s.opened else "rate_limit_backoff")
            s.tokens = min(self.burst, s.tokens + (now - s.updated) * self.rate)
            s.updated = now
            if s.tokens < 1:
                s.blocked_until = now + (1 - s.tokens) / self.rate
                raise Gap("local_rate_limit")
            s.tokens -= 1
            s.probing = s.opened
            s.requests += 1

    def finish(self, p, reason=None):
        with self._lock:
            now = self.clock()
            s = self._get(p, now)
            while s.failures and s.failures[0] <= now - self.window:
                s.failures.popleft()
            if reason:
                s.errors += 1
                s.failures.append(now)
                if s.probing or len(s.failures) >= self.threshold:
                    s.opened = True
                delay = min(60, 2 ** min(len(s.failures) - 1, 6) + self.jitter())
                if s.opened:
                    delay = max(self.cooldown, delay)
                s.blocked_until = max(s.blocked_until, now + delay)
            elif s.probing:
                s.failures.clear()
                s.opened = False
                s.blocked_until = 0
            s.probing = False

    def health(self):
        rows = []
        with self._lock:
            now = self.clock()
            for c in NETWORKS:
                for kind in ("rpc", "indexer"):
                    for p in providers(c, kind):
                        s = self._get(p, now)
                        rows.append(
                            dict(
                                p.public(),
                                state=s.state(now),
                                backoff_ms=max(0, int((s.blocked_until - now) * 1000)),
                                requests=s.requests,
                                errors=s.errors,
                            )
                        )
        return {"schema_version": "provider-health/1", "providers": rows}


DEFAULT_POOL = ProviderPool()


def health():
    return DEFAULT_POOL.health()
