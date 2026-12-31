"""Shared wire format for the v0.6 investigation workspace."""
import hashlib
import json
import re
from fractions import Fraction

DAG_VERSION = "fund-flow-dag/1"
PACKET_VERSION = "freeze-packet/1"
CHAINS = {1: "Ethereum", 42161: "Arbitrum", 8453: "Base", 137: "Polygon", 56: "BNB"}
DISCLAIMER = ("FIFO (Clayton's Case) and Haircut (Pro-Rata) are accounting conventions. "
              "Neither establishes ownership, guilt, or individual coin provenance. "
              "Verify labels and coverage gaps independently before outreach.")
FIELDS = {
    "dag": "schema_version dag_id content_sha256 created_at_utc mode provenance_class seeds nodes edges patterns summary",
    "seed": "seed_id chain_id tx_hash block_number timestamp_utc from_address to_address asset asset_symbol decimals raw_amount",
    "node": "node_id entity_id chain_id address layer hop_min hop_max first_seen_ts last_seen_ts entity_class label label_tier label_source is_loopback incoming_raw_fifo outgoing_raw_fifo remaining_raw_fifo incoming_raw_haircut outgoing_raw_haircut remaining_raw_haircut coverage_gaps expandable expanded metadata",
    "edge": "edge_id source_node_id target_node_id chain_id tx_hash log_index block_number timestamp_utc leg_type asset asset_symbol decimals raw_amount fifo_allocated_raw haircut_allocated_raw accounting_delta_raw confidence bridge_protocol bridge_correlation_id pattern_tags evidence_refs",
    "pattern": "pattern_type node_ids edge_ids metrics",
    "summary": "totals disagreement_summary cex_targets unresolved_bridges coverage_gaps conservation_check",
    "packet": "schema_version packet_id dag_id dag_content_sha256 packet_sha256 generated_at_utc provenance_class methodology_disclaimer incident_summary exchange_requests evidence_appendix",
    "request": "service_name service_category confidence_tier label_source deposit_addresses deposits outreach_template_subject outreach_template_body",
    "deposit": "chain_id tx_hash block_number timestamp_utc from_address deposit_address asset asset_symbol raw_amount fifo_attributed_raw haircut_attributed_raw hop_distance shortest_path_tx_hashes shortest_path_edge_ids",
}
ENTITIES = "victim exploiter intermediary dex_router bridge mixer cex_hot_wallet cex_deposit contract unlabelled".split()
LEGS = "native erc20 internal dex_swap bridge_out bridge_in mixer_in fee".split()
PATTERNS = "peel_chain fan_out fan_in round_trip_loop dex_hop cross_chain_bridge mixer_exit cex_cashout".split()


def exact(value):
    if type(value) is not str or not re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*)?", value):
        raise ValueError("expected exact integer or rational string")
    result = Fraction(value)
    if str(result) != value:
        raise ValueError("noncanonical amount")
    return result


def check_numbers(obj):
    if isinstance(obj, float):
        raise ValueError("binary float")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if "raw" in k.split("_") and not isinstance(v, (dict, list)):
                if exact(v) < 0 and "delta" not in k:
                    raise ValueError("negative amount")
                if k == "raw_amount" and "/" in v:
                    raise ValueError("fractional base units")
            check_numbers(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            check_numbers(v)


def canonical(obj):
    check_numbers(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def pin(obj, field="content_sha256"):
    return {**obj, field: digest({k: v for k, v in obj.items() if k != field})}


def require_fields(obj, kind):
    if not isinstance(obj, dict) or set(FIELDS[kind].split()).difference(obj):
        raise ValueError(f"incomplete {kind}")
    check_numbers(obj)

FIELD_VERSION = "field-scorecard/1"
WATCH_EVENTS = ("dormant_funds_moved", "dex_swap_detected",
                "bridge_exit_detected", "cex_deposit_detected")
