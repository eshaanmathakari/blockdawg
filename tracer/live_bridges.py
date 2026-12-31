"""Conservative protocol matching for live normalized bridge evidence."""

from datetime import datetime

from . import bridge_correlate as bc
from .bridge_stitcher import stitch
from .live_orchestrator import TRANSFER, Gap, _int, _utc
from .networks import NETWORKS
from .open_labels import TOKENS


def decode_receipt_logs(receipt, chain_id):
    """Decode supported protocol logs through the canonical bridge decoders."""
    if (
        not isinstance(receipt, dict)
        or type(receipt.get("status")) not in (int, str)
        or receipt.get("status") not in (1, "0x1", "0x01")
    ):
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


# Published deployments, never accept an arbitrary contract emitting a matching topic.
# https://developers.circle.com/cctp/v1/evm-smart-contracts
MESSENGER = {
    1: "0xbd3fa81b58ba92a82136038b25adec7066af3155",
    42161: "0x19330d10d9cc8751218eaf51e8885d058642e08a",
    8453: "0x1682ae6375c4e4a97e4b583bc394c861a46d8962",
    137: "0x9daf8c91aefae50b9c0e69629d3f6ca40ca3b3fe",
}
# TokenMessenger.depositForBurn pays the local minter, which burns USDC.
MINTER = {
    1: "0xc4922d64a24675e16e1586e3e3aa56c06fabe907",
    42161: "0xe7ed1fa7f45d05c508232aa32649d89b73b8ba48",
    8453: "0xe45b133ddc64be80252b0e9c75a8e74ef280eed6",
    137: "0x10f7835f827d6cf035115e10c50a853d7fb2d2ec",
}
TRANSMITTER = {
    1: "0x0a992d191deec32afe36203ad87d7d289a738f81",
    42161: "0xc30362313fbba5cf9163f0bb16a0e01f01a896ca",
    8453: "0xad09780d193884d503182ad4588450c416d6f9d4",
    137: "0xf3be9355363857f3e001be68856a2f96b4c39ba9",
}
# https://github.com/stargate-protocol/stargate-v2/tree/main/packages/stg-evm-v2/deployments
OFT_POOLS = {
    (1, "USDC"): "0xc026395860db2d07ee33e05fe50ed7bd583189c7",
    (42161, "USDC"): "0xe8cdf27acd73a434d661c84887215f7598e7d0d3",
    (8453, "USDC"): "0x27a16dc786820b16e5c9028b75b99f6f604b5d26",
    (137, "USDC"): "0x9aa02d4fae7f58b8e8f34c66e756cc734dac7fe4",
    (1, "ETH"): "0x77b2043768d28e9c9ab44e1abfc95944bce57931",
    (42161, "ETH"): "0xa45b5130f36cdca45667738e2a258ab09f4a5f7f",
    (8453, "ETH"): "0xdc181bd607330aeebef6ea62e03e5e1fb4b6f7c7",
}
# https://gitlab.com/thorchain/thornode/-/blob/develop/x/thorchain/router_upgrade_info.go
_ROUTER = "0x00dc6100103bc402d490aee3f9a5560cbd91f1d4"
ROUTERS = {
    1: [
        _ROUTER,
        "0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146",
        "0xc145990e84155416144c532e31f89b840ca8c2ce",
    ],
    56: [_ROUTER, "0xb30ec53f98ff5947ede720d32ac2da7e52a5f56b"],
    8453: [_ROUTER, "0x68208d99746b805a1ae41421950a47b711e35681"],
}
# TransferOut(address indexed vault,address indexed to,address asset,uint256 amount,string memo)
TRANSFER_OUT = "0xa9cd03aa3c1b4515114539cd53d22085129d495cb9e9f9af77864526240f1bf7"


def _word(address):
    return "0x" + address[2:].rjust(64, "0")


def _symbol(chain, asset):
    return (
        NETWORKS[chain].native
        if NETWORKS[chain].native == asset
        else TOKENS.get((chain, asset))
    )


def _token(chain, symbol):
    if NETWORKS[chain].native == symbol:
        return symbol
    return next(
        (token for (c, token), name in TOKENS.items() if c == chain and name == symbol),
        None,
    )


def gap_details(leg):
    info = dict(
        bridge_protocol=leg.protocol,
        bridge_correlation_id=leg.correlation_key,
        destination_chain=leg.dest_chain_name,
        destination_asset=leg.dest_asset,
        target_address=leg.recipient,
    )
    if leg.protocol == bc.PROTOCOL_THORCHAIN:
        memo = dict(leg.metadata["memo"])
        # DAG keys with a 'raw' component are reserved for exact money.
        memo["text"] = memo.pop("raw")
        info["memo"] = memo
    return info


def _route(row, src):
    chain, dest = src.chain_id, src.dest_chain_id
    symbol = _symbol(chain, row["asset"])
    if (
        dest not in NETWORKS
        or dest == chain
        or not symbol
        or row["decimals"] != (6 if symbol == "USDC" else 18)
    ):
        raise Gap("unsupported_bridge_destination_or_unit")
    asset = _token(dest, symbol)
    if (
        not asset
        or src.sender != row["from_address"]
        and src.protocol != bc.PROTOCOL_THORCHAIN
    ):
        raise Gap("unverified_bridge_unit")
    if src.protocol == bc.PROTOCOL_CCTP:
        if (
            src.contract != MESSENGER.get(chain)
            or symbol != "USDC"
            or src.metadata["burnToken"] != row["asset"]
            or dest not in MESSENGER
            or src.metadata["destinationTokenMessenger"] != _word(MESSENGER[dest])
            or row["to_address"] != MINTER.get(chain)
        ):
            raise Gap("invalid_cctp_route")
        return (
            asset,
            TRANSMITTER[dest],
            [
                bc.TOPIC_CCTP_MESSAGE_RECEIVED,
                None,
                f"0x{int(src.metadata['nonce']):064x}",
            ],
        )
    if src.protocol == bc.PROTOCOL_OFT:
        target = OFT_POOLS.get((dest, symbol))
        if (
            not target
            or src.contract != OFT_POOLS.get((chain, symbol))
            or row["to_address"] != src.contract
        ):
            raise Gap("unverified_oft_route")
        return asset, target, [bc.TOPIC_OFT_RECEIVED, src.correlation_key]
    if src.protocol == bc.PROTOCOL_THORCHAIN:
        if (
            src.contract not in ROUTERS.get(chain, [])
            or dest not in ROUTERS
            or row["to_address"] != src.contract
            or row["asset"] != src.asset
            or src.dest_asset != asset
        ):
            raise Gap("unverified_thorchain_route")
        return asset, ROUTERS[dest], [TRANSFER_OUT, None, _word(src.recipient)]
    raise Gap("unsupported_bridge")


def _outbound(log, dest):
    meta = bc._log_meta(log, dest)
    data = bc._data_bytes(log["data"])
    if len(log["topics"]) != 3 or bc._word_uint(data, 2) != 96:
        raise Gap("invalid_thorchain_payout")
    memo = bc.parse_thorchain_memo(bc._read_dynamic_bytes(data, 0, 2).decode())
    if memo.action != "OUT":
        return None
    asset = bc._word_addr(data, 0)
    if asset == bc.ZERO_ADDRESS:
        asset = NETWORKS[dest].native
    return bc.CrossChainLeg(
        protocol=bc.PROTOCOL_THORCHAIN,
        direction="destination",
        chain_id=dest,
        tx=meta["tx"],
        block=meta["block"],
        log_index=meta["logIndex"],
        contract=meta["contract"],
        asset=asset,
        sender=bc._topic_address(log["topics"][1]),
        recipient=bc._topic_address(log["topics"][2]),
        raw_amount=str(bc._word_uint(data, 1)),
        correlation_key=memo.outbound_tx,
        dest_chain_id=dest,
    )


def _decode_exit(log, dest):
    if log["topics"][0].lower() == TRANSFER_OUT:
        return _outbound(log, dest)
    return bc.extract_leg_from_log(log, dest)


def _window(client, dest, timestamp):
    """Use time only to bound discovery; never use it to accept a pair."""
    head = client.rpc(dest, "eth_getBlockByNumber", ["latest", False])
    hi = _int(head["number"])
    then = int(datetime.fromisoformat(timestamp).timestamp())
    delta = _int(head["timestamp"]) - then
    if delta < 0:
        raise Gap("bridge_destination_behind")
    # Target a window near the deposit. Refine older ranges using block timestamps.
    per_minute = {1: 5, 42161: 240, 8453: 30, 137: 30, 56: 80}[dest]
    anchor = hi
    for _ in range(4):
        if abs(delta) * per_minute < 60 * 64:
            break
        anchor = min(hi, max(1, anchor - delta * per_minute // 60))
        block = client.rpc(dest, "eth_getBlockByNumber", [hex(anchor), False])
        delta = _int(block["timestamp"]) - then
    return max(1, anchor - 128), min(hi, anchor + 1791)


def _one(records):
    if len(records) != 1:
        raise Gap("unresolved_bridge")
    return records[0]


def _payout(receipt, leg, asset, src):
    """Bind the emitted claim to an actual same-receipt ERC20 credit."""
    if not asset.startswith("0x"):
        return -1
    matches = []
    for log in receipt["logs"]:
        topics = log["topics"]
        if (
            log["address"].lower() == asset
            and len(topics) == 3
            and topics[0] == TRANSFER
            and topics[2].lower() == _word(leg.recipient)
            and _int(log["data"]) == int(leg.raw_amount)
        ):
            if src.protocol == bc.PROTOCOL_CCTP and topics[1] != bc.ZERO_BYTES32:
                continue
            if src.protocol != bc.PROTOCOL_CCTP and topics[1].lower() != _word(
                leg.contract
            ):
                continue
            matches.append(_int(log["logIndex"]))
    return _one(matches)


def _check_receipt(receipt, tx):
    if _int(receipt["status"]) != 1 or receipt["transactionHash"].lower() != tx:
        raise Gap("invalid_bridge_receipt")
    for log in receipt["logs"]:
        if (
            log.get("removed")
            or log["blockHash"] != receipt["blockHash"]
            or _int(log["blockNumber"]) != _int(receipt["blockNumber"])
            or log["transactionHash"].lower() != tx
        ):
            raise Gap("inconsistent_bridge_receipt")


def continue_bridge(client, row):
    """Find and verify one destination receipt. No row mutation before all checks pass."""
    c = row["chain_id"]
    receipt = client.rpc(c, "eth_getTransactionReceipt", [row["tx_hash"]])
    _check_receipt(receipt, row["tx_hash"])
    block = client.rpc(c, "eth_getBlockByNumber", [receipt["blockNumber"], False])
    if (
        block["hash"] != receipt["blockHash"]
        or _int(receipt["blockNumber"]) != row["block_number"]
        or _utc(block["timestamp"]) != row["timestamp_utc"]
    ):
        raise Gap("bridge_clock_or_fork_mismatch")
    src = _one(
        [
            leg
            for leg in decode_receipt_logs(receipt, c)
            if leg.direction == "source"
            and (
                leg.raw_amount == row["raw_amount"]
                or (
                    leg.protocol == bc.PROTOCOL_OFT
                    and row["asset"] == "ETH"
                    and int(leg.raw_amount) < int(row["raw_amount"])
                )
            )
        ]
    )
    dest = src.dest_chain_id
    asset, emitter, topics = _route(row, src)
    lo, hi = _window(client, dest, row["timestamp_utc"])
    logs = client.rpc(
        dest,
        "eth_getLogs",
        [dict(address=emitter, topics=topics, fromBlock=hex(lo), toBlock=hex(hi))],
    )
    addresses = emitter if isinstance(emitter, list) else [emitter]

    def candidates(logs):
        for log in logs:
            if (
                log["address"].lower() not in addresses
                or log["topics"][:1] != topics[:1]
            ):
                continue
            leg = _decode_exit(log, dest)
            if (
                leg
                and leg.correlation_key == src.correlation_key
                and lo <= leg.block <= hi
            ):
                yield leg

    locator = _one(list(candidates(logs)))
    fill = client.rpc(dest, "eth_getTransactionReceipt", [locator.tx])
    _check_receipt(fill, locator.tx)
    dst = _one(list(candidates(fill["logs"])))
    if (
        dst != locator
        or (src.protocol != bc.PROTOCOL_THORCHAIN and dst.source_chain_id != c)
        or bc.correlate_legs([src], [dst]).hops[0].status != "matched"
        or int(dst.raw_amount) > int(src.raw_amount)
        or dst.recipient == bc.ZERO_ADDRESS
    ):
        raise Gap("invalid_bridge_pair")
    if src.protocol == bc.PROTOCOL_CCTP and (
        dst.sender != src.contract
        or dst.metadata.get("burnToken") != row["asset"]
        or dst.metadata.get("burnBodyVersion") != 0
    ):
        raise Gap("invalid_cctp_message")
    if src.protocol == bc.PROTOCOL_THORCHAIN and (
        dst.recipient != src.recipient or dst.asset != asset
    ):
        raise Gap("invalid_thorchain_payout")
    paid = _payout(fill, dst, asset, src)
    block = client.rpc(dest, "eth_getBlockByNumber", [fill["blockNumber"], False])
    if (
        block["hash"] != fill["blockHash"]
        or _utc(block["timestamp"]) < row["timestamp_utc"]
    ):
        raise Gap("bridge_clock_or_fork_mismatch")
    meta = dict(
        bridge_correlation_id=src.correlation_key,
        bridge_protocol=src.protocol,
        bridge_recipient=dst.recipient,
        source_chain_id=c,
        dest_chain_id=dest,
        dest_asset=asset,
    )
    result = dict(
        meta,
        chain_id=dest,
        tx_hash=dst.tx,
        block_number=dst.block,
        log_index=dst.log_index,
        leg_type="bridge_in",
        timestamp_utc=_utc(block["timestamp"]),
        transaction_index=_int(fill["transactionIndex"]),
        from_address=dst.contract,
        to_address=dst.recipient,
        asset=asset,
        asset_symbol=_symbol(dest, asset),
        decimals=row["decimals"],
        raw_amount=dst.raw_amount,
        bridge_contract=dst.contract,
        payment_log_index=paid,
    )
    row.update(
        meta,
        leg_type="bridge_out",
        bridge_contract=src.contract,
        bridge_log_index=src.log_index,
        payment_log_index=row["log_index"],
        log_index=src.log_index,
    )
    return result
