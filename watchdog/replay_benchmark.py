"""Real historical Ethereum attack deployment replay benchmark.

Evaluates BlockDawg Watchdog (Stage 1 -> Stage 2 -> Stage 3) against:
1. Real, on-chain-verified historical Ethereum DeFi exploit contract-creation
   transactions (where ``tx.to`` is null and ``receipt.contractAddress`` is the
   exploit contract).
2. A window of real normal mainnet blocks from around the same period to
   measure false-alarm rate on actual Ethereum deployment traffic.

Offline mode (default) runs deterministically against small synthetic fixtures
so unit tests and CI require zero network access. Pass ``--live`` to replay
against a real Ethereum archive RPC.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

from watchdog.bytecode import extract_features
from watchdog.deep_verify import DeepVerifier, make_routescan_index_fetch
from watchdog.evm_adapter import EvmChainAdapter
from watchdog.models import DeploymentEvent, WatchdogAlert, build_alert, verdict_rank
from watchdog.scorer import HeuristicDecisionModel, score_deployment

# Every tx hash, block number, deployer, and contract below was verified live
# against Ethereum mainnet archive RPC (ethereum-rpc.publicnode.com) and
# Routescan Etherscan-compatible history API.
HISTORICAL_ATTACKS: tuple[dict[str, Any], ...] = (
    {
        "incident": "Euler Finance (2023-03-13, contract #1)",
        "chain": "ethereum",
        "block_number": 16817994,
        "tx_hash": "0x725db76cf4bf3bdc72be4f755ed72df4adbc8e4e803c044617cc11e34907ccdc",
        "deployer": "0x5f259d0b76665c337c6104145894f4d1d2758b8c",
        "contract_address": "0xebc29199c817dc47ba12e3f86102564d640cbf99",
        "exploit_tx_hash": "0xc310a0affe2169d1f6feec1c63dbc7f7c62a887fa48795d327d4d2da2d6b111d",
        "exploit_block": 16817996,
        "note": "Deployed 2 blocks before the ~$197M flash-loan exploit transaction.",
    },
    {
        "incident": "Euler Finance (2023-03-13, contract #2)",
        "chain": "ethereum",
        "block_number": 16818013,
        "tx_hash": "0x684f82f596f8d211b85893abf85a9e1d9d686bfd5c17131467f93eb782bd1d2d",
        "deployer": "0x5f259d0b76665c337c6104145894f4d1d2758b8c",
        "contract_address": "0xe4eb1f9ff2edf4e390fe00dcc37c024a33e68767",
        "exploit_tx_hash": "0xc310a0affe2169d1f6feec1c63dbc7f7c62a887fa48795d327d4d2da2d6b111d",
        "exploit_block": 16817996,
        "note": "Second contract deployed by the same Euler exploiter EOA.",
    },
    {
        "incident": "Beanstalk Farms (2022-04-17, malicious BIP-18 contract)",
        "chain": "ethereum",
        "block_number": 14595637,
        "tx_hash": "0xd09b72275962b03dd96205f8077fdc08bec87c0ebd07e431aadc760f31f34b01",
        "deployer": "0x1c5dcdd006ea78a7e4783f9e6021c32935a10fb4",
        "contract_address": "0x259a2795624b8a17bc7eb312a94504ad0f615d1e",
        "exploit_tx_hash": "0x68cdec0ac76454c3b0f7af0b8a3895db00adf6daaf3b50a99716858c4fa54c6f",
        "exploit_block": 14595906,
        "note": "Exploiter funded via Synapse Bridge internal transfers at block 14594950.",
    },
)

DEFAULT_NORMAL_BLOCK_START = 16817960
DEFAULT_NORMAL_BLOCK_END = 16817979  # 20 real mainnet blocks prior to Euler exploit


def _final_label_and_score(alert: WatchdogAlert) -> tuple[str, int]:
    if alert.deep is not None:
        return alert.deep.final_label, alert.deep.final_score
    return alert.triage.label, alert.triage.score


def _summarize_alert(alert: WatchdogAlert, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    label, score = _final_label_and_score(alert)
    row: dict[str, Any] = {
        "block_number": alert.deployment.block_number,
        "tx_hash": alert.deployment.tx_hash,
        "deployer": alert.deployment.deployer,
        "contract_address": alert.deployment.contract_address,
        "deployer_nonce": alert.deployment.deployer_nonce,
        "triage_label": alert.triage.label,
        "triage_score": alert.triage.score,
        "final_label": label,
        "final_score": score,
        "signals": [s.code for s in alert.triage.signals],
        "deep_signals": (
            [s.code for s in alert.deep.funding_risk_signals]
            if alert.deep is not None
            else []
        ),
        "matched_protocols": [p.get("name", "") for p in alert.triage.matched_protocols],
        "summary": alert.deep.summary if alert.deep is not None else None,
        "alert_sha256": alert.alert_sha256,
    }
    if extra:
        row.update(extra)
    return row


def evaluate_event(
    event: DeploymentEvent,
    *,
    scorer: HeuristicDecisionModel,
    verifier: DeepVerifier | None = None,
    deep_threshold: str = "SUSPICIOUS",
    deep_all: bool = False,
) -> WatchdogAlert:
    """Run a single DeploymentEvent through Stage 2 triage and optional Stage 3 verification."""
    features = extract_features(event.creation_bytecode, event.deployed_bytecode)
    triage = scorer.score(event, features)
    deep = None
    if verifier is not None and (
        deep_all or verdict_rank(triage.label) >= verdict_rank(deep_threshold)
    ):
        deep = verifier.verify(event, features, triage)
    return build_alert(event, features, triage, deep)


def _offline_fixtures() -> tuple[list[tuple[dict[str, Any], DeploymentEvent]], list[DeploymentEvent]]:
    """Return deterministic synthetic fixtures for offline replay-eval sanity checks."""
    # Synthetic flash-loan + Euler + Aave V2 bytecode (PUSH20s + executeOperation selector).
    euler_push = "73" + "27182842e098f60e3d576794a5bffb0777e025d3"
    aave_push = "73" + "7d2768de32b0b80b7a3454c06bdac94a69ddc7a9"
    cb_push = "63" + "920f5c84"  # Aave V2 executeOperation
    attack_code = "0x" + cb_push + euler_push + aave_push + "ff"  # SELFDESTRUCT

    attacks = [
        (
            {"incident": "synthetic-flashloan-exploit", "note": "Offline synthetic fixture"},
            DeploymentEvent(
                chain="ethereum",
                chain_id=1,
                block_number=16817994,
                block_timestamp=1678701000,
                tx_hash="0x" + "11" * 32,
                tx_index=0,
                deployer="0x" + "aa" * 20,
                contract_address="0x" + "bb" * 20,
                creation_bytecode=attack_code,
                deployed_bytecode=attack_code,
                deployer_nonce=0,
                deployer_balance_wei=str(10**18),
            ),
        ),
    ]
    normal = [
        DeploymentEvent(
            chain="ethereum",
            chain_id=1,
            block_number=16817960,
            block_timestamp=1678700600,
            tx_hash="0x" + "22" * 32,
            tx_index=1,
            deployer="0x" + "cc" * 20,
            contract_address="0x" + "dd" * 20,
            # Simple EIP-1167 minimal proxy clone
            creation_bytecode="0x363d3d373d3d3d363d73" + "33" * 20 + "5af43d82803e903d91602b57fd5bf3",
            deployed_bytecode="0x363d3d373d3d3d363d73" + "33" * 20 + "5af43d82803e903d91602b57fd5bf3",
            deployer_nonce=42,
            deployer_balance_wei=str(5 * 10**18),
        ),
    ]
    return attacks, normal


def run_replay_benchmark(
    *,
    live: bool = False,
    chain: str = "ethereum",
    normal_from: int = DEFAULT_NORMAL_BLOCK_START,
    normal_to: int = DEFAULT_NORMAL_BLOCK_END,
    deep_threshold: str = "WATCH",
    deep_all: bool = False,
    rpc_url: str | None = None,
    alert_threshold: str = "WATCH",
) -> dict[str, Any]:
    """Run the historical attack + normal-block replay benchmark."""
    started = time.monotonic()
    scorer = HeuristicDecisionModel()
    attack_results: list[dict[str, Any]] = []
    normal_results: list[dict[str, Any]] = []
    errors: list[str] = []

    if not live:
        fixtures, normal_events = _offline_fixtures()
        for meta, event in fixtures:
            alert = evaluate_event(event, scorer=scorer)
            attack_results.append(_summarize_alert(alert, {"incident": meta["incident"], "note": meta["note"]}))
        for event in normal_events:
            alert = evaluate_event(event, scorer=scorer)
            normal_results.append(_summarize_alert(alert))
        mode = "offline_synthetic"
    else:
        rpc_urls = [rpc_url] if rpc_url else None
        adapter = EvmChainAdapter(chain=chain, rpc_urls=rpc_urls)
        verifier = DeepVerifier(
            adapter.client,
            index_fetch=make_routescan_index_fetch(chain_id=adapter.chain_id),
            run_fork=False,
        )
        mode = "live_archive_rpc"

        for spec in HISTORICAL_ATTACKS:
            try:
                event = adapter.get_tx_deployment(spec["tx_hash"])
            except Exception as exc:
                errors.append(f"attack {spec['tx_hash']}: {type(exc).__name__}: {exc}")
                continue
            if event is None:
                errors.append(f"attack {spec['tx_hash']}: not found or not a contract creation")
                continue
            alert = evaluate_event(
                event,
                scorer=scorer,
                verifier=verifier,
                deep_threshold=deep_threshold,
                deep_all=True,  # Always deep-verify benchmark attacks
            )
            attack_results.append(
                _summarize_alert(
                    alert,
                    {
                        "incident": spec["incident"],
                        "exploit_block": spec["exploit_block"],
                        "note": spec["note"],
                    },
                )
            )

        for blk in range(normal_from, normal_to + 1):
            try:
                deployments = adapter.get_block_deployments(blk)
            except Exception as exc:
                errors.append(f"block {blk}: {type(exc).__name__}: {exc}")
                continue
            for event in deployments:
                alert = evaluate_event(
                    event,
                    scorer=scorer,
                    verifier=verifier,
                    deep_threshold=deep_threshold,
                    deep_all=deep_all,
                )
                normal_results.append(_summarize_alert(alert))

    threshold_rank = verdict_rank(alert_threshold)
    attacks_flagged = sum(1 for r in attack_results if verdict_rank(r["final_label"]) >= threshold_rank)
    attacks_suspicious = sum(
        1 for r in attack_results if verdict_rank(r["final_label"]) >= verdict_rank("SUSPICIOUS")
    )
    normal_flagged = sum(1 for r in normal_results if verdict_rank(r["final_label"]) >= threshold_rank)
    normal_suspicious = sum(
        1 for r in normal_results if verdict_rank(r["final_label"]) >= verdict_rank("SUSPICIOUS")
    )

    elapsed = round(time.monotonic() - started, 3)
    return {
        "mode": mode,
        "chain": chain,
        "alert_threshold": alert_threshold,
        "deep_threshold": deep_threshold,
        "normal_block_window": [normal_from, normal_to] if live else None,
        "elapsed_seconds": elapsed,
        "metrics": {
            "attack_count": len(attack_results),
            "attacks_flagged_at_threshold": attacks_flagged,
            "attacks_suspicious_or_critical": attacks_suspicious,
            "catch_rate": round(attacks_flagged / len(attack_results), 4) if attack_results else None,
            "normal_deployment_count": len(normal_results),
            "normal_flagged_at_threshold": normal_flagged,
            "normal_suspicious_or_critical": normal_suspicious,
            "false_alarm_rate": round(normal_flagged / len(normal_results), 4) if normal_results else None,
            "suspicious_false_alarm_rate": (
                round(normal_suspicious / len(normal_results), 4) if normal_results else None
            ),
        },
        "attacks": attack_results,
        "normal_deployments": normal_results,
        "errors": errors,
    }


def write_summary(summary: dict[str, Any], out_path: str) -> None:
    """Write benchmark JSON summary to out_path (refusing to write inside .git)."""
    abs_path = os.path.abspath(out_path)
    parts = abs_path.split(os.sep)
    if ".git" in parts:
        raise ValueError(f"Refusing to write output inside .git: {abs_path}")
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)
        fh.write("\n")
