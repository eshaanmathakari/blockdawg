"""Conservative protocol matching for live normalized bridge evidence."""

from . import bridge_correlate as bc
from .bridge_stitcher import stitch
from .live_orchestrator import Gap


def decode_receipt_logs(receipt, chain_id):
    """Decode supported protocol logs through the canonical bridge decoders."""
    if not isinstance(receipt, dict) or receipt.get("status") not in (1, "0x1", "0x01"):
        raise Gap("invalid_bridge_receipt")
    result = []
    for log in receipt.get("logs", []):
        leg = bc.extract_leg_from_log(log, chain_id)
        if leg is not None:
            if (
                log.get("removed")
                or leg.tx.lower() != receipt["transactionHash"].lower()
                or leg.block != int(str(receipt["blockNumber"]), 0)
                or log.get("blockHash") != receipt.get("blockHash")
            ):
                raise Gap("inconsistent_bridge_receipt")
            result.append(leg)
    return result


def match(transfers, gaps=None):
    """Match only explicit, decoder-derived correlation ids; preserve unresolved gaps.

    In particular, a THORChain source without an observed outbound leg remains a
    visible gap and is never paired by address, time, or approximate value.
    """
    return stitch(transfers, gaps)
