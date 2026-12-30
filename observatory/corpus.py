"""Curated seed corpus for BlockDawg Observatory.

Covers all canonical attack vectors plus benign/false-alarm and novel-anomaly
controls. Every item carries explicit provenance:
  - ``historical_reconstruction``: well-known public historical incidents with
    multi-revision timelines (initial report -> accounting update -> recovery/closure).
  - ``synthetic_fixture``: clearly labeled deterministic test/benchmark fixtures
    (NEVER represented as live real-world hacks).

All monetary values use exact integer/Decimal strings (never binary floats).
"""

from __future__ import annotations

from observatory.incident_model import (
    AttributionRecord,
    CoverageSummary,
    EvidenceItem,
    FinancialImpact,
    IncidentRecord,
    append_revision,
    build_incident_record,
)
from observatory.taxonomy import VectorAssessment, normalize_signals


def _make_ronin_2022() -> IncidentRecord:
    base = build_incident_record(
        incident_id="hist-ronin-2022",
        title="Ronin Network Bridge Validator Compromise",
        protocol="Ronin Bridge",
        chain="ethereum",
        status="investigating",
        first_observed_at="2022-03-23T15:30:00Z",
        first_observed_block=14442886,
        provenance="historical_reconstruction",
        coverage=CoverageSummary(
            status="partial",
            blocks_attempted=12,
            blocks_observed=10,
            blocks_failed=2,
            gaps=({"bucket": "unserved_by_rpc", "detail": "Initial discovery delayed 6 days; downstream hops partially indexed."},),
        ),
        attack_vectors=normalize_signals(
            ["validator_compromise", "multisig_quorum_compromise", "bridge_drain"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="615000000.00",
            uncertain_exposure_usd_exact="10000000.00",
            recovered_usd_exact="0.00",
            native_amounts=(
                {"asset": "ETH", "chain": "ethereum", "raw_amount": "173600000000000000000000", "decimals": 18},
                {"asset": "USDC", "chain": "ethereum", "raw_amount": "25500000000000", "decimals": 6},
            ),
            accounting_conventions={
                "fifo": {"labeled_terminal_share": "0.420000", "conserved": True},
                "haircut": {"labeled_terminal_share": "0.415000", "conserved": True},
                "conservation_ok": True,
                "seed_principal_raw": "173600000000000000000000",
            },
            uncertainty_notes=("USD figure reflects approximate March 2022 valuation; native token amounts are exact.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="ronin-ev-001",
                kind="on_chain_withdrawal",
                fact_type="on_chain_fact",
                source="https://etherscan.io/address/0x1a2a1c938ce3ec39b6d47113c7955baa9dd454f2",
                observed_at="2022-03-23T15:30:00Z",
                summary="Two forged withdrawal transactions drained 173,600 ETH and 25.5M USDC from the Ronin bridge lockbox.",
                data={"eth_raw": "173600000000000000000000", "usdc_raw": "25500000000000"},
            ),
            EvidenceItem(
                evidence_id="ronin-ev-002",
                kind="external_disclosure",
                fact_type="external_claim",
                source="https://roninblockchain.substack.com/p/community-alert-ronin-validators",
                observed_at="2022-03-29T16:00:00Z",
                summary="Bridge operator disclosed 5 of 9 validator signatures were compromised.",
                data={"claimed_loss_usd_exact": "625000000.00", "evidence_refs": ["ronin-ev-001"]},
            ),
        ),
        attributions=(
            AttributionRecord(
                entity="Lazarus Group (OFAC-designated)",
                status="confirmed",
                sources=("https://home.treasury.gov/news/press-releases/jy0701",),
                notes="Publicly designated by US Treasury OFAC in April 2022.",
            ),
        ),
    )
    rev2 = append_revision(
        base,
        actor="observatory.reconciler",
        reason="Updated confirmed loss and marked full block coverage after archive backfill",
        timestamp="2022-04-14T18:00:00Z",
        status="confirmed",
        coverage=CoverageSummary(status="complete", blocks_attempted=12, blocks_observed=12, blocks_failed=0),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="625000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            native_amounts=base.financial_impact.native_amounts,
            accounting_conventions={
                "fifo": {"labeled_terminal_share": "0.680000", "conserved": True},
                "haircut": {"labeled_terminal_share": "0.672000", "conserved": True},
                "conservation_ok": True,
                "seed_principal_raw": "173600000000000000000000",
            },
            uncertainty_notes=("USD valuation reflects approximate incident-date market prices.",),
        ),
        new_evidence=(
            EvidenceItem(
                evidence_id="ronin-ev-003",
                kind="accounting_report",
                fact_type="on_chain_fact",
                source="https://home.treasury.gov/news/press-releases/jy0701",
                observed_at="2022-04-14T18:00:00Z",
                summary="OFAC linked recipient address to Ronin bridge outflows; full outflow conservation verified.",
                data={"conserved": True, "destination_address": "0x098b716b8aaf21512996dc57eb0615e2383e2f96"},
            ),
        ),
    )
    return append_revision(
        rev2,
        actor="observatory.reconciler",
        reason="Recorded partial law-enforcement seizure/recovery milestone",
        timestamp="2022-09-08T12:00:00Z",
        status="mitigated",
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="625000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="30000000.00",
            native_amounts=base.financial_impact.native_amounts,
            accounting_conventions=rev2.financial_impact.accounting_conventions,
            uncertainty_notes=("USD valuation approximate; partial seizure announced September 2022.",),
        ),
        new_evidence=(
            EvidenceItem(
                evidence_id="ronin-ev-004",
                kind="recovery_event",
                fact_type="external_claim",
                source="https://www.chainalysis.com/blog/axie-infinity-ronin-hack-seizure-2022/",
                observed_at="2022-09-08T12:00:00Z",
                summary="Approximately $30M in stolen funds reported seized by law enforcement.",
                data={"claimed_recovered_usd_exact": "30000000.00", "evidence_refs": ["ronin-ev-001"]},
            ),
        ),
    )


def _make_beanstalk_2022() -> IncidentRecord:
    base = build_incident_record(
        incident_id="hist-beanstalk-2022",
        title="Beanstalk Farms Flash-Loan Governance Drain",
        protocol="Beanstalk Farms",
        chain="ethereum",
        status="investigating",
        first_observed_at="2022-04-17T12:09:00Z",
        first_observed_block=14602790,
        provenance="historical_reconstruction",
        coverage=CoverageSummary(status="complete", blocks_attempted=4, blocks_observed=4, blocks_failed=0),
        attack_vectors=normalize_signals(
            ["flash_loan_voting", "emergency_execute_abuse", "quorum_bypass", "FLASHLOAN_CALLBACK"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="182000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            native_amounts=(
                {"asset": "ETH", "chain": "ethereum", "raw_amount": "24830000000000000000000", "decimals": 18},
            ),
            accounting_conventions={
                "fifo": {"labeled_terminal_share": "0.910000", "conserved": True},
                "haircut": {"labeled_terminal_share": "0.910000", "conserved": True},
                "conservation_ok": True,
                "seed_principal_raw": "24830000000000000000000",
            },
            uncertainty_notes=("Protocol collateral losses exceeded net attacker ETH proceeds (~$76M).",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="bean-ev-001",
                kind="on_chain_tx",
                fact_type="on_chain_fact",
                source="https://etherscan.io/tx/0xcd314668aaa9bbfebaf1a0bd2b6553d01dd58899c508d4729fa7311dc5d33ad7",
                observed_at="2022-04-17T12:09:00Z",
                summary="Single-tx flash loan acquired supermajority voting power and triggered emergencyCommit on BIP-18.",
                data={"block_number": 14602790, "conserved": True},
            ),
            EvidenceItem(
                evidence_id="bean-ev-002",
                kind="post_mortem",
                fact_type="static_observation",
                source="https://bean.money/blog/beanstalk-governance-exploit",
                observed_at="2022-04-17T20:00:00Z",
                summary="Governance lacked snapshot checkpoint delay between deposit and emergencyCommit execution.",
            ),
        ),
        attributions=(
            AttributionRecord(entity="unidentified_exploiter", status="unknown", notes="Funds routed to Tornado Cash."),
        ),
    )
    return append_revision(
        base,
        actor="observatory.reconciler",
        reason="Confirmed governance bypass classification and Tornado Cash terminal exit",
        timestamp="2022-04-18T10:00:00Z",
        status="confirmed",
        new_evidence=(
            EvidenceItem(
                evidence_id="bean-ev-003",
                kind="dual_accounting_report",
                fact_type="on_chain_fact",
                source="https://etherscan.io/tx/0xcd314668aaa9bbfebaf1a0bd2b6553d01dd58899c508d4729fa7311dc5d33ad7",
                observed_at="2022-04-18T10:00:00Z",
                summary="Dual accounting confirmed conserved ETH outflows exiting via mixer deposits.",
                data={"conserved": True},
            ),
        ),
    )


def _make_nomad_2022() -> IncidentRecord:
    base = build_incident_record(
        incident_id="hist-nomad-2022",
        title="Nomad Bridge Zero-Root Initializer Bypass",
        protocol="Nomad Bridge",
        chain="ethereum",
        status="investigating",
        first_observed_at="2022-08-01T21:32:00Z",
        first_observed_block=15259101,
        provenance="historical_reconstruction",
        coverage=CoverageSummary(status="complete", blocks_attempted=40, blocks_observed=40, blocks_failed=0),
        attack_vectors=normalize_signals(
            ["initializer_hijack", "zero_root_acceptance", "merkle_proof_bypass", "bridge_drain"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="190000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            native_amounts=(
                {"asset": "WBTC", "chain": "ethereum", "raw_amount": "100000000000", "decimals": 8},
                {"asset": "USDC", "chain": "ethereum", "raw_amount": "67000000000000", "decimals": 6},
            ),
            accounting_conventions={
                "fifo": {"labeled_terminal_share": "0.510000", "conserved": True},
                "haircut": {"labeled_terminal_share": "0.495000", "conserved": True},
                "conservation_ok": True,
            },
            uncertainty_notes=("Hundreds of copycat callers drained funds concurrently across ~3 hours.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="nomad-ev-001",
                kind="on_chain_tx",
                fact_type="on_chain_fact",
                source="https://etherscan.io/tx/0xa5fe9d044e4f3e5aa5bc4c0709333cd2190cba0f4e7f16bcf73f49f83e4a5460",
                observed_at="2022-08-01T21:32:00Z",
                summary="Routine upgrade initialized confirmAt[0x00] = 1, letting unproved messages pass Replica.process().",
                data={"block_number": 15259101},
            ),
        ),
        attributions=(
            AttributionRecord(entity="multi-actor_crowd_exploit", status="disputed", notes="Mix of opportunistic drainers, MEV bots, and whitehats."),
        ),
    )
    return append_revision(
        base,
        actor="observatory.reconciler",
        reason="Recorded partial whitehat recoveries into Nomad recovery multisig",
        timestamp="2022-08-15T16:00:00Z",
        status="mitigated",
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="190000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="36000000.00",
            native_amounts=base.financial_impact.native_amounts,
            accounting_conventions=base.financial_impact.accounting_conventions,
            uncertainty_notes=("Approximate USD totals; recovery funds sent to announced recovery multisig.",),
        ),
        new_evidence=(
            EvidenceItem(
                evidence_id="nomad-ev-002",
                kind="recovery_event",
                fact_type="on_chain_fact",
                source="https://medium.com/nomad-xyz-blog/nomad-bridge-hack-root-cause-analysis-875ad2e5aacd",
                observed_at="2022-08-15T16:00:00Z",
                summary="Approximately $36M in assets returned by whitehats to the Nomad recovery wallet.",
                data={"claimed_recovered_usd_exact": "36000000.00"},
            ),
        ),
    )


def _make_mango_2022() -> IncidentRecord:
    base = build_incident_record(
        incident_id="hist-mango-2022",
        title="Mango Markets Oracle Price Skew Drain",
        protocol="Mango Markets",
        chain="solana",
        status="confirmed",
        first_observed_at="2022-10-11T22:18:00Z",
        first_observed_block=155059200,
        provenance="historical_reconstruction",
        coverage=CoverageSummary(status="complete", blocks_attempted=5, blocks_observed=5, blocks_failed=0),
        attack_vectors=normalize_signals(
            ["spot_price_oracle", "low_liquidity_mark_price", "price_skew_collateral_borrow"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="114000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Non-EVM chain incident demonstrating protocol-agnostic taxonomy coverage.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="mango-ev-001",
                kind="on_chain_position",
                fact_type="on_chain_fact",
                source="https://www.sec.gov/litigation/litreleases/lr-25623",
                observed_at="2022-10-11T22:18:00Z",
                summary="Thin-liquidity MNGO perp/spot price skew enabled inflated unrealized PnL collateral borrows.",
            ),
        ),
        attributions=(
            AttributionRecord(
                entity="Avraham Eisenberg",
                status="confirmed",
                sources=("https://www.sec.gov/litigation/litreleases/lr-25623",),
                notes="Publicly self-identified and subject to federal enforcement actions.",
            ),
        ),
    )
    return append_revision(
        base,
        actor="observatory.reconciler",
        reason="Recorded governance-approved partial treasury return",
        timestamp="2022-10-15T14:00:00Z",
        status="mitigated",
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="114000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="67000000.00",
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Approximate USD valuation at incident date.",),
        ),
        new_evidence=(
            EvidenceItem(
                evidence_id="mango-ev-002",
                kind="recovery_event",
                fact_type="on_chain_fact",
                source="https://www.sec.gov/litigation/litreleases/lr-25623",
                observed_at="2022-10-15T14:00:00Z",
                summary="Approximately $67M returned to Mango DAO treasury following governance vote.",
                data={"claimed_recovered_usd_exact": "67000000.00"},
            ),
        ),
    )


def _make_euler_2023() -> IncidentRecord:
    base = build_incident_record(
        incident_id="hist-euler-2023",
        title="Euler Finance Donation & Liquidation Invariant Exploit",
        protocol="Euler Finance",
        chain="ethereum",
        status="investigating",
        first_observed_at="2023-03-13T08:56:00Z",
        first_observed_block=16817996,
        provenance="historical_reconstruction",
        coverage=CoverageSummary(status="complete", blocks_attempted=6, blocks_observed=6, blocks_failed=0),
        attack_vectors=normalize_signals(
            ["donation_attack", "liquidation_invariant_break", "health_factor_desync", "FLASHLOAN_CALLBACK"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="197000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            native_amounts=(
                {"asset": "ETH", "chain": "ethereum", "raw_amount": "84940000000000000000000", "decimals": 18},
            ),
            accounting_conventions={
                "fifo": {"labeled_terminal_share": "0.180000", "conserved": True},
                "haircut": {"labeled_terminal_share": "0.175000", "conserved": True},
                "conservation_ok": True,
                "seed_principal_raw": "84940000000000000000000",
            },
            uncertainty_notes=("USD figure approximate at March 2023 prices; multi-asset pool drain (DAI, USDC, WBTC, stETH).",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="euler-ev-001",
                kind="on_chain_tx",
                fact_type="on_chain_fact",
                source="https://etherscan.io/tx/0xc310a0affe2169d1f6feec1c63dbc7f7c62a887fa48795d327d4d2da2d6b111d",
                observed_at="2023-03-13T08:56:00Z",
                summary="Flash-loaned funds combined with donateToReserves created self-liquidatable bad debt positions.",
                data={"block_number": 16817996},
            ),
            EvidenceItem(
                evidence_id="euler-ev-002",
                kind="static_observation",
                fact_type="static_observation",
                source="https://etherscan.io/address/0xe025e3ca2be02316033184551d4d3aa22024d9dc",
                observed_at="2023-03-13T11:00:00Z",
                summary="donateToReserves() omitted checkLiquidity() invariant enforcement on the donor account.",
            ),
        ),
        attributions=(
            AttributionRecord(entity="unidentified_exploiter_returned_funds", status="unknown", notes="Later returned recoverable assets via on-chain messages."),
        ),
    )
    rev2 = append_revision(
        base,
        actor="observatory.reconciler",
        reason="Updated accounting after multi-asset reconciliation and confirmed root cause",
        timestamp="2023-03-14T15:00:00Z",
        status="confirmed",
        new_evidence=(
            EvidenceItem(
                evidence_id="euler-ev-003",
                kind="dual_accounting_report",
                fact_type="on_chain_fact",
                source="https://etherscan.io/tx/0xc310a0affe2169d1f6feec1c63dbc7f7c62a887fa48795d327d4d2da2d6b111d",
                observed_at="2023-03-14T15:00:00Z",
                summary="Multi-asset conservation confirmed across DAI, USDC, WBTC, and stETH reserves.",
                data={"conserved": True},
            ),
        ),
    )
    return append_revision(
        rev2,
        actor="observatory.reconciler",
        reason="All recoverable funds returned to Euler deployer wallet in late March / early April 2023",
        timestamp="2023-04-04T09:00:00Z",
        status="resolved",
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="197000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="197000000.00",
            native_amounts=base.financial_impact.native_amounts,
            accounting_conventions=rev2.financial_impact.accounting_conventions,
            uncertainty_notes=("Recovery completed; minor gas/slippage delta omitted from rounded USD summary.",),
        ),
        new_evidence=(
            EvidenceItem(
                evidence_id="euler-ev-004",
                kind="recovery_event",
                fact_type="on_chain_fact",
                source="https://etherscan.io/address/0xc69857409822c90bd249e5be3b959a2d248617a1",
                observed_at="2023-04-04T09:00:00Z",
                summary="Exploiter returned all recoverable ETH and DAI assets to Euler deployer treasury.",
                data={"claimed_recovered_usd_exact": "197000000.00"},
            ),
        ),
    )


def _make_curve_vyper_2023() -> IncidentRecord:
    base = build_incident_record(
        incident_id="hist-curve-vyper-2023",
        title="Curve / Vyper Compiler Reentrancy Lock Malfunction",
        protocol="Curve Finance",
        chain="ethereum",
        status="confirmed",
        first_observed_at="2023-07-30T13:30:00Z",
        first_observed_block=17806055,
        provenance="historical_reconstruction",
        coverage=CoverageSummary(status="complete", blocks_attempted=15, blocks_observed=15, blocks_failed=0),
        attack_vectors=normalize_signals(
            ["compiler_reentrancy_lock_bug", "read_only_reentrancy", "SOL-004"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="61000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Impacted multiple Vyper 0.2.15-0.3.0 pools across Curve/Alchemix/JPEG'd/Metronome.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="curve-ev-001",
                kind="static_observation",
                fact_type="static_observation",
                source="https://hackmd.io/@vyperlang/HKUgL16s3",
                observed_at="2023-07-30T16:00:00Z",
                summary="Vyper 0.2.15, 0.2.16, and 0.3.0 allocated separate storage slots per @nonreentrant function.",
            ),
            EvidenceItem(
                evidence_id="curve-ev-002",
                kind="on_chain_tx",
                fact_type="on_chain_fact",
                source="https://etherscan.io/block/17806055",
                observed_at="2023-07-30T13:30:00Z",
                summary="Re-entrant remove_liquidity / add_liquidity calls drained multiple ETH/stable pools.",
            ),
        ),
        attributions=(
            AttributionRecord(entity="multiple_actors_and_mev", status="disputed", notes="Included whitehat frontrunners and opportunistic exploiters."),
        ),
    )
    return append_revision(
        base,
        actor="observatory.reconciler",
        reason="Recorded partial whitehat and bounty-negotiated recoveries",
        timestamp="2023-08-06T20:00:00Z",
        status="mitigated",
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="61000000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="45000000.00",
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Approximate recovery aggregate across affected protocols (Curve/Alchemix/JPEG'd).",),
        ),
        new_evidence=(
            EvidenceItem(
                evidence_id="curve-ev-003",
                kind="recovery_event",
                fact_type="on_chain_fact",
                source="https://hackmd.io/@vyperlang/HKUgL16s3",
                observed_at="2023-08-06T20:00:00Z",
                summary="Roughly 73% of drained assets returned via whitehat MEV and bounty agreements.",
                data={"claimed_recovered_usd_exact": "45000000.00"},
            ),
        ),
    )


def _make_synth_erc4626_inflation() -> IncidentRecord:
    return build_incident_record(
        incident_id="synth-erc4626-inflation",
        title="[SYNTHETIC] ERC-4626 First-Depositor Share Inflation & Conflicting Rumor",
        protocol="DemoVault (Synthetic)",
        chain="base",
        status="investigating",
        first_observed_at="2026-10-05T09:15:00Z",
        first_observed_block=21000120,
        provenance="synthetic_fixture",
        coverage=CoverageSummary(
            status="partial",
            blocks_attempted=10,
            blocks_observed=8,
            blocks_failed=2,
            gaps=({"bucket": "unserved_by_rpc", "detail": "Archive trace unavailable for 2 internal call blocks."},),
        ),
        attack_vectors=normalize_signals(["share_inflation", "erc4626_rounding", "donation_attack"]),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="250000.00",
            uncertain_exposure_usd_exact="40000.00",
            recovered_usd_exact="0.00",
            native_amounts=({"asset": "USDC", "chain": "base", "raw_amount": "250000000000", "decimals": 6},),
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Synthetic fixture for testing conflicting-claim detection and coverage-gap abstention.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="synth-erc4626-ev-001",
                kind="on_chain_trace",
                fact_type="on_chain_fact",
                source="synthetic://base/block/21000120",
                observed_at="2026-10-05T09:15:00Z",
                summary="Vault share price jumped after 1 wei mint + direct USDC donation; subsequent deposit rounded to 0 shares.",
                data={"raw_loss_usdc": "250000000000"},
            ),
            EvidenceItem(
                evidence_id="synth-erc4626-ev-002",
                kind="external_claim",
                fact_type="external_claim",
                source="rumor://social-thread/unverified",
                observed_at="2026-10-05T10:00:00Z",
                summary="Unverified social post claims $2,400,000 drained from DemoVault.",
                data={"claimed_loss_usd_exact": "2400000.00", "unverified": True},
            ),
        ),
        attributions=(
            AttributionRecord(entity="unknown", status="unknown", notes="Synthetic scenario; no attribution asserted."),
        ),
    )


def _make_synth_permit_delegate_drain() -> IncidentRecord:
    return build_incident_record(
        incident_id="synth-permit-delegate-drain",
        title="[SYNTHETIC] Unlimited Approval & Untrusted Delegatecall Router Drain",
        protocol="DemoRouter (Synthetic)",
        chain="arbitrum",
        status="confirmed",
        first_observed_at="2026-11-12T14:40:00Z",
        first_observed_block=275400881,
        provenance="synthetic_fixture",
        coverage=CoverageSummary(status="complete", blocks_attempted=3, blocks_observed=3, blocks_failed=0),
        attack_vectors=normalize_signals(
            ["SCR-003", "SOL-005", "arbitrary_transfer_from", "EMPTY_RUNTIME_IN_CONSTRUCTOR", "HAS_SELFDESTRUCT"]
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="88000.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            native_amounts=({"asset": "USDC", "chain": "arbitrum", "raw_amount": "88000000000", "decimals": 6},),
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Synthetic fixture exercising approval_delegate_drain + atomic_constructor_attack.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="synth-perm-ev-001",
                kind="static_finding",
                fact_type="static_observation",
                source="scanner:SOL-005:DemoRouter.sol:84",
                observed_at="2026-11-12T14:40:00Z",
                summary="Unvalidated delegatecall target accepts arbitrary calldata with active ERC-20 MAX_UINT256 approvals.",
            ),
            EvidenceItem(
                evidence_id="synth-perm-ev-002",
                kind="watchdog_deployment",
                fact_type="on_chain_fact",
                source="synthetic://arbitrum/block/275400881",
                observed_at="2026-11-12T14:41:00Z",
                summary="Ephemeral constructor contract executed batch transferFrom calls and self-destructed.",
            ),
        ),
        attributions=(
            AttributionRecord(entity="unknown", status="unknown", notes="Synthetic scenario."),
        ),
    )


def _make_synth_novel_anomaly() -> IncidentRecord:
    return build_incident_record(
        incident_id="synth-novel-anomaly",
        title="[SYNTHETIC] Novel Unclassified Outflow Anomaly (Abstention Test)",
        protocol="NovelPool (Synthetic)",
        chain="ethereum",
        status="monitoring",
        first_observed_at="2026-12-01T03:00:00Z",
        first_observed_block=21305001,
        provenance="synthetic_fixture",
        coverage=CoverageSummary(
            status="partial",
            blocks_attempted=5,
            blocks_observed=3,
            blocks_failed=2,
            gaps=({"bucket": "unserved_by_rpc", "detail": "Pre-state storage diff unavailable."},),
        ),
        attack_vectors=(
            VectorAssessment(
                vector_id="unknown_anomalous_behavior",
                confidence=0.35,
                supporting_signals=("novel_opcode_sequence", "unusual_gas_pattern"),
                uncertainty_reasons=("no_known_attack_vector_matched_threshold", "pre_state_missing"),
                primary=True,
            ),
        ),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="0.00",
            uncertain_exposure_usd_exact="125000.00",
            recovered_usd_exact="0.00",
            accounting_conventions={},
            uncertainty_notes=("Synthetic fixture verifying conservative abstention when signals are novel.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="synth-novel-ev-001",
                kind="watchdog_triage",
                fact_type="static_observation",
                source="synthetic://watchdog/novel-signal",
                observed_at="2026-12-01T03:00:00Z",
                summary="Unusual calldata pattern and sudden balance shift observed without matching any known vector.",
            ),
        ),
        attributions=(
            AttributionRecord(entity="unknown", status="unknown", notes="Abstaining from attribution."),
        ),
    )


def _make_synth_benign_control() -> IncidentRecord:
    return build_incident_record(
        incident_id="synth-benign-factory-ctrl",
        title="[SYNTHETIC] Benign Minimal-Proxy Factory Deployment (False-Alarm Control)",
        protocol="StandardFactory (Synthetic)",
        chain="ethereum",
        status="false_positive",
        first_observed_at="2026-12-10T11:20:00Z",
        first_observed_block=21370042,
        provenance="synthetic_fixture",
        coverage=CoverageSummary(status="complete", blocks_attempted=1, blocks_observed=1, blocks_failed=0),
        attack_vectors=normalize_signals(["BENIGN_FACTORY_DEPLOYMENT", "KNOWN_BENIGN_CODE_HASH"]),
        financial_impact=FinancialImpact(
            confirmed_loss_usd_exact="0.00",
            uncertain_exposure_usd_exact="0.00",
            recovered_usd_exact="0.00",
            accounting_conventions={"conservation_ok": True},
            uncertainty_notes=("Benign control fixture confirming zero false-positive loss escalation.",),
        ),
        evidence=(
            EvidenceItem(
                evidence_id="synth-benign-ev-001",
                kind="watchdog_deployment",
                fact_type="on_chain_fact",
                source="synthetic://ethereum/block/21370042",
                observed_at="2026-12-10T11:20:00Z",
                summary="EIP-1167 clone deployed from allowlisted benign factory with matching known bytecode hash.",
            ),
        ),
        attributions=(
            AttributionRecord(entity="n/a_benign_deployment", status="confirmed", sources=("synthetic://allowlist",)),
        ),
    )


def build_seed_corpus() -> list[IncidentRecord]:
    """Return the complete ordered seed corpus (historical + clearly labeled synthetic)."""
    return [
        _make_ronin_2022(),
        _make_beanstalk_2022(),
        _make_nomad_2022(),
        _make_mango_2022(),
        _make_euler_2023(),
        _make_curve_vyper_2023(),
        _make_synth_erc4626_inflation(),
        _make_synth_permit_delegate_drain(),
        _make_synth_novel_anomaly(),
        _make_synth_benign_control(),
    ]
