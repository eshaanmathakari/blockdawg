"""Bounded acquisition. Only normalized observations enter the replay tape."""

import calendar
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from copy import deepcopy
from datetime import datetime, timezone
from http.client import HTTPException

from . import bridge_correlate as bc
from .dag_engine import build_dag, replay_dag
from .dag_schema import CHAINS, digest, pin
from .networks import NETWORKS
from .open_labels import SPOKES, TOKENS, load_labels
from .provider_pool import DEFAULT_POOL, Gap, Provider, providers

TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def _request(url, payload=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode() if payload else None,
        headers={"Content-Type": "application/json", "User-Agent": "BlockDawg/0.7b"},
    )
    with urllib.request.urlopen(req, timeout=8) as response:
        data = response.read(8_000_001)
        if len(data) > 8_000_000:
            raise Gap("truncated_page")
        return json.loads(data)


def _int(x):
    if type(x) is int and x >= 0:
        return x
    if not isinstance(x, str) or not re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", x):
        raise ValueError("invalid quantity")
    return int(x, 16 if x.startswith("0x") else 10)


def _utc(seconds):
    return (
        datetime.fromtimestamp(_int(seconds), timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


class Client:
    """Per-job budget and private ordered acquisition tape.

    Replay consumes the same logical requests, including their failed attempts,
    without consulting process circuit state, configured endpoints or the network.
    """

    def __init__(self, budget, cancelled, *, pool=None, replay=None):
        if type(budget) is not int or not 1 <= budget <= 500:
            raise ValueError("budget")
        self.remaining = budget
        self.failures = []
        self.cancelled = cancelled
        self.pool = pool or DEFAULT_POOL
        self.tape = []
        self._bytes_remaining = 64 * 1024 * 1024
        self._replay = iter(replay) if replay is not None else None
        self._cache = {}

    def _logical(self, operation, fn):
        key = digest(operation)
        if self.cancelled():
            raise Gap("cancelled")
        if self._replay is not None:
            record = deepcopy(next(self._replay, None))
            if (
                not record
                or record["operation"] != key
                or record["cost"] > self.remaining
            ):
                raise Gap("replay_request_mismatch")
            self.tape.append(record)
            self.remaining -= record["cost"]
            self.failures.extend(record["failures"])
            if "error" in record:
                raise Gap(record["error"])
            return record["result"]
        record = dict(operation=key, attempts=[])
        budget, offset = self.remaining, len(self.failures)
        try:
            result = fn(record["attempts"])
            record["result"] = result
            return result
        except Gap as exc:
            record["error"] = str(exc)
            raise
        finally:
            record.update(cost=budget - self.remaining, failures=self.failures[offset:])
            self.tape.append(record)

    def _attempt(self, p, attempts, url, payload, validate):
        if self.cancelled():
            raise Gap("cancelled")
        if not self.remaining:
            raise Gap("budget_exhausted")
        if self._bytes_remaining <= 0:
            raise Gap("response_budget_exhausted")
        attempt = p.public()
        attempts.append(attempt)
        try:
            self.pool.acquire(p)
        except Gap as exc:
            attempt["error"] = str(exc)
            raise
        self.remaining -= 1
        try:
            reply = _request(url, payload)
            # Never persist HTTP headers, URLs, provider diagnostic strings or keys.
            # Raw payloads that reflect credentials are not usable observations.
            encoded = json.dumps(reply)
            self._bytes_remaining -= len(encoded)
            if self._bytes_remaining < 0:
                raise Gap("response_budget_exhausted")
            secrets = [os.getenv("ALCHEMY_API_KEY"), os.getenv("ETHERSCAN_API_KEY")]
            if p.provider == "configured":
                secrets.append(p.url)
            if any(value and len(value) >= 6 and value in encoded for value in secrets):
                raise Gap("invalid_provider_reply")
            # Record the validated projection only. Untrusted error strings can
            # contain credentials, and Alchemy display amounts can be floats.
            value = validate(reply)
            attempt["response"] = value
            self.pool.finish(p)
            return value
        except urllib.error.HTTPError as exc:
            error = "rate_limit" if exc.code == 429 else "provider_http_error"
        except Gap as exc:
            error = str(exc)
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            HTTPException,
            OverflowError,
            IndexError,
        ):
            error = "provider_failure"
        self.pool.finish(p, error)
        attempt["error"] = error
        raise Gap(error)

    def _pooled(self, c, kind, attempts, invoke, address=""):
        error = "provider_unavailable"
        for p in providers(c, kind):
            try:
                return invoke(p, attempts)
            except Gap as exc:
                error = str(exc)
                self.failures.append(
                    dict(chain_id=c, address=address, provider=p.provider, reason=error)
                )
                if not self.remaining or self.cancelled():
                    break
        raise Gap(error)

    def read(self, url, payload=None):
        # Across status is an untrusted locator; only keep the candidate tx.
        query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        c = _int(query["originChainId"][0])
        p = Provider(c, "indexer", "across", url)
        return self._logical(
            ["locator", query, payload],
            lambda attempts: self._attempt(
                p,
                attempts,
                url,
                payload,
                lambda r: {"fillTx": r.get("fillTx") or r.get("fillTxHash")},
            ),
        )

    def rpc(self, c, method, args):
        def validate(reply):
            if reply.get("truncated") or reply.get("next_page_params"):
                raise Gap("truncated_page")
            if reply.get("error") or reply.get("result") is None:
                raise Gap("rpc_unavailable")
            result = reply["result"]
            if method in ("eth_call", "eth_blockNumber"):
                _int(result)
            elif method == "eth_getLogs":
                if not isinstance(result, list) or not all(
                    isinstance(item, dict) for item in result
                ):
                    raise Gap("invalid_rpc_result")
            elif method == "eth_getTransactionReceipt":
                expected_tx = args[0].lower()
                if result["transactionHash"].lower() != expected_tx or not isinstance(
                    result["logs"], list
                ):
                    raise Gap("invalid_rpc_result")
                _int(result["blockNumber"])
                _int(result["status"])
                if not result["blockHash"]:
                    raise Gap("invalid_rpc_result")
            elif method == "eth_getTransactionByHash":
                _int(result["value"])
                _int(result["blockNumber"])
                if not result["blockHash"] or result["hash"].lower() != args[0].lower():
                    raise Gap("invalid_rpc_result")
            elif method == "eth_getBlockByNumber":
                if not result["hash"] or (
                    args[1] and not isinstance(result["transactions"], list)
                ):
                    raise Gap("invalid_rpc_result")
                _int(result["timestamp"])
            return result

        key = digest([c, method, args])
        cacheable = method in ("eth_getTransactionByHash", "eth_getTransactionReceipt")
        if cacheable and key in self._cache:
            return self._cache[key]

        def invoke(p, attempts):
            return self._attempt(
                p,
                attempts,
                p.url,
                dict(jsonrpc="2.0", id=1, method=method, params=args),
                validate,
            )

        result = self._logical(
            [c, method, args], lambda attempts: self._pooled(c, "rpc", attempts, invoke)
        )
        if cacheable:
            self._cache[key] = result
        return result

    def _alchemy(self, p, attempts, address, asset, start, end, limit):
        token = asset.startswith("0x")

        def validate(body):
            data = body["result"]
            if data.get("pageKey"):
                raise Gap("truncated_page")
            rows = []
            for item in data["transfers"]:
                raw = item["rawContract"]
                timestamp = datetime.fromisoformat(item["metadata"]["blockTimestamp"])
                row = {
                    "from": item["from"],
                    "to": item["to"],
                    "hash": item["hash"],
                    "value": raw["value"],
                    "blockNumber": item["blockNum"],
                    "timeStamp": calendar.timegm(timestamp.utctimetuple()),
                }
                if token:
                    row.update(
                        contractAddress=raw["address"],
                        tokenDecimal=raw["decimal"],
                        tokenSymbol=item.get("asset") or asset,
                        logIndex=item["uniqueId"].split(":log:")[1],
                    )
                _row(p.chain_id, row, asset)
                rows.append(row)
            return rows

        results = []
        for direction in ("fromAddress", "toAddress"):
            params = {
                direction: address,
                "category": ["erc20" if token else "external"],
                "fromBlock": hex(start),
                "toBlock": hex(end) if end else "latest",
                "order": "asc",
                "maxCount": hex(limit),
                "withMetadata": True,
            }
            if token:
                params["contractAddresses"] = [asset]
            results.extend(
                self._attempt(
                    p,
                    attempts,
                    p.url,
                    dict(
                        jsonrpc="2.0",
                        id=1,
                        method="alchemy_getAssetTransfers",
                        params=[params],
                    ),
                    validate,
                )
            )
        return sorted(
            results, key=lambda r: (_int(r["blockNumber"]), _int(r.get("logIndex", 0)))
        )

    def history(self, c, address, asset, start, end):
        limit = 100
        params = dict(
            module="account",
            action="tokentx" if asset.startswith("0x") else "txlist",
            address=address,
            startblock=start,
            endblock=end or 999999999,
            page=1,
            offset=limit,
            sort="asc",
        )
        if asset.startswith("0x"):
            params["contractaddress"] = asset

        def acquire(attempts):
            partial = []

            def validate(data):
                result = data.get("result")
                if not isinstance(result, list) or (
                    data.get("status") == "0"
                    and (
                        result
                        or "no transactions" not in str(data.get("message", "")).lower()
                    )
                ):
                    raise Gap(
                        "rate_limit"
                        if "rate limit" in str(result).lower()
                        else "indexer_unavailable"
                    )
                for row in result:
                    # Etherscan-style tokentx can omit logIndex. Require all
                    # other fields now, hydrate the position from RPC below.
                    if asset.startswith("0x") and "logIndex" not in row:
                        _row(c, dict(row, logIndex=0), asset)
                    else:
                        _row(c, row, asset)
                if (
                    len(result) >= limit
                    or data.get("next_page_params")
                    or data.get("truncated")
                ):
                    partial.append(result[:limit])
                    attempts[-1]["response"] = partial[-1]
                    raise Gap("truncated_page")
                return result

            def invoke(p, attempts):
                if p.provider == "alchemy_transfers":
                    return self._alchemy(p, attempts, address, asset, start, end, limit)
                query = dict(params)
                if p.provider == "etherscan":
                    query.update(chainid=c, apikey=os.environ["ETHERSCAN_API_KEY"])
                return self._attempt(
                    p,
                    attempts,
                    p.url + "?" + urllib.parse.urlencode(query),
                    None,
                    validate,
                )

            try:
                complete = self._pooled(c, "indexer", attempts, invoke, address)
            except Gap:
                if not partial or self.cancelled():
                    raise
                complete = None
            if not partial:
                return [complete, False]

            def payments(page):
                indexed = {}
                for raw in page:
                    record = raw
                    if asset.startswith("0x") and "logIndex" not in raw:
                        record = dict(raw, logIndex=0)
                    row = _row(c, record, asset)
                    if row:
                        position = row["log_index"] if record is raw else None
                        indexed[row["tx_hash"], position] = (raw, row)
                return indexed

            # Compare identities even when providers return equal page lengths.
            # Each partial page is bounded and retained on its attempt for replay.
            merged = payments(complete or [])
            disagree = False
            for page in partial:
                for identity, pair in payments(page).items():
                    if identity not in merged:
                        disagree |= complete is not None
                        merged[identity] = pair
                    elif merged[identity][1] != pair[1]:
                        disagree = True
            if disagree:
                self.failures.append(
                    dict(chain_id=c, address=address, reason="indexer_disagreement")
                )
            if not disagree and complete is not None:
                return [complete, False]
            ordered = sorted(
                merged.values(),
                key=lambda pair: tuple(
                    pair[1][key]
                    for key in (
                        "block_number",
                        "transaction_index",
                        "log_index",
                        "tx_hash",
                    )
                ),
            )
            return [[raw for raw, _ in ordered], True]

        try:
            page, full = self._logical(
                [c, "history", address, asset, start, end], acquire
            )
            if asset.startswith("0x"):
                hydrated = []
                for raw in page:
                    if "logIndex" in raw:
                        hydrated.append(raw)
                        continue
                    try:
                        receipt = self.rpc(
                            c, "eth_getTransactionReceipt", [raw["hash"]]
                        )
                        candidate = _row(c, dict(raw, logIndex=0), asset)
                        if not candidate:
                            continue
                        matches = _payment_logs(receipt, candidate)
                        if len(matches) != 1:
                            raise Gap("ambiguous_token_log_index")
                        hydrated.append(
                            dict(
                                raw,
                                logIndex=matches[0]["logIndex"],
                                transactionIndex=receipt["transactionIndex"],
                            )
                        )
                    except Gap as exc:
                        self.failures.append(
                            dict(chain_id=c, address=address, reason=str(exc))
                        )
                        full = True
                        if not self.remaining or self.cancelled():
                            break
                page = hydrated
            return page, full
        except Gap as exc:
            if (
                not self.remaining
                or self.cancelled()
                or str(exc) == "replay_request_mismatch"
            ):
                raise
        # Public RPCs have no native address index. Scan a bounded, declared
        # window and require successful receipts before counting any value.
        head = end or _int(self.rpc(c, "eth_blockNumber", []))
        lo = start or max(1, head - 3)
        hi = min(head, lo + 3)
        self.failures.append(
            dict(
                chain_id=c,
                address=address,
                reason="bounded_rpc_window",
                from_block=lo,
                through_block=hi,
            )
        )
        result = []
        if asset.startswith("0x"):
            topic = "0x" + address[2:].rjust(64, "0")
            decimals = self.rpc(
                c, "eth_call", [dict(to=asset, data="0x313ce567"), hex(lo)]
            )
            for topics in ([TRANSFER, topic], [TRANSFER, None, topic]):
                logs = self.rpc(
                    c,
                    "eth_getLogs",
                    [
                        dict(
                            address=asset,
                            fromBlock=hex(lo),
                            toBlock=hex(hi),
                            topics=topics,
                        )
                    ],
                )
                for log in logs[:limit]:
                    if log.get("removed") or len(log["topics"]) != 3:
                        continue
                    blk = self.rpc(
                        c, "eth_getBlockByNumber", [log["blockNumber"], False]
                    )
                    if blk["hash"] != log["blockHash"]:
                        raise Gap("block_hash_mismatch")
                    result.append(
                        dict(
                            log,
                            hash=log["transactionHash"],
                            timeStamp=blk["timestamp"],
                            value=log["data"],
                            tokenSymbol=asset,
                            tokenDecimal=decimals,
                            contractAddress=asset,
                            **{
                                "from": "0x" + log["topics"][1][-40:],
                                "to": "0x" + log["topics"][2][-40:],
                            },
                        )
                    )
        else:
            for number in range(lo, hi + 1):
                block = self.rpc(c, "eth_getBlockByNumber", [hex(number), True])
                for tx in block["transactions"]:
                    if address not in (tx["from"], tx["to"]) or not _int(tx["value"]):
                        continue
                    receipt = self.rpc(c, "eth_getTransactionReceipt", [tx["hash"]])
                    if receipt["blockHash"] != block["hash"]:
                        raise Gap("block_hash_mismatch")
                    if _int(receipt["status"]) == 1:
                        result.append(dict(tx, timeStamp=block["timestamp"]))
        result.sort(
            key=lambda t: (
                _int(t["blockNumber"]),
                _int(t["transactionIndex"]),
                _int(t.get("logIndex", 0)),
            )
        )
        return result[:limit], len(result) >= limit or not start or hi < head


def _row(c, row, asset):
    if (
        row.get("isError", "0") != "0"
        or row.get("txreceipt_status") == "0"
        or not row.get("to")
        or not _int(row["value"])
    ):
        return None
    token = asset.startswith("0x")
    if token and row["contractAddress"].lower() != asset:
        return None
    if (
        not re.fullmatch("0x[0-9a-fA-F]{64}", row["hash"])
        or any(not re.fullmatch("0x[0-9a-fA-F]{40}", row[x]) for x in ("from", "to"))
        or not _int(row["blockNumber"])
        or (
            token
            and (
                _int(row["tokenDecimal"]) > 255
                or not isinstance(row["tokenSymbol"], str)
            )
        )
    ):
        raise Gap("invalid_provider_record")
    if token and "logIndex" not in row:
        raise Gap("missing_token_log_index")
    return dict(
        chain_id=c,
        tx_hash=row["hash"].lower(),
        block_number=_int(row["blockNumber"]),
        timestamp_utc=_utc(row["timeStamp"]),
        from_address=row["from"].lower(),
        to_address=row["to"].lower(),
        asset=asset,
        asset_symbol=TOKENS.get((c, asset), row["tokenSymbol"])
        if token
        else NETWORKS[c].native,
        decimals=_int(row["tokenDecimal"]) if token else 18,
        raw_amount=str(_int(row["value"])),
        log_index=_int(row["logIndex"]) if token else -1,
        transaction_index=_int(row.get("transactionIndex", "0")),
        leg_type="erc20" if token else "native",
    )


def _payment_logs(receipt, row):
    topics = [
        TRANSFER,
        *["0x" + row[k][2:].zfill(64) for k in ("from_address", "to_address")],
    ]
    return [
        log
        for log in receipt["logs"]
        if log["address"].lower() == row["asset"]
        and not log.get("removed")
        and [x.lower() for x in log["topics"]] == topics
        and _int(log["data"]) == _int(row["raw_amount"])
        and log["blockHash"] == receipt["blockHash"]
        and _int(log["blockNumber"]) == row["block_number"]
        and log["transactionHash"].lower() == row["tx_hash"]
    ]


def _transaction(client, c, txid, asset):
    tx = client.rpc(c, "eth_getTransactionByHash", [txid])
    receipt = client.rpc(c, "eth_getTransactionReceipt", [txid])
    if (
        tx["hash"].lower() != txid
        or receipt["transactionHash"].lower() != txid
        or _int(receipt["status"]) != 1
        or tx["blockHash"] != receipt["blockHash"]
        or any(receipt.get(k, tx[k]) != tx[k] for k in ("from", "to"))
    ):
        raise Gap("failed_or_inconsistent_receipt")
    block = client.rpc(c, "eth_getBlockByNumber", [tx["blockNumber"], False])
    if block["hash"] != tx["blockHash"]:
        raise Gap("block_hash_mismatch")
    row = dict(tx, timeStamp=block["timestamp"])
    if asset.startswith("0x"):
        logs = [
            l
            for l in receipt["logs"]
            if l["address"].lower() == asset
            and len(l["topics"]) == 3
            and l["topics"][0].lower() == TRANSFER
            and _int(l["data"])
        ]
        if len(logs) > 1:
            from .live_bridges import MESSENGER, MINTER, decode_receipt_logs

            burns = [
                leg
                for leg in decode_receipt_logs(receipt, c)
                if leg.protocol == bc.PROTOCOL_CCTP
                and leg.direction == "source"
                and leg.contract == MESSENGER.get(c)
                and leg.metadata["burnToken"] == asset
            ]
            if len(burns) == 1:
                logs = [
                    log
                    for log in logs
                    if "0x" + log["topics"][1][-40:] == burns[0].sender
                    and "0x" + log["topics"][2][-40:] == MINTER[c]
                    and _int(log["data"]) == _int(burns[0].raw_amount)
                ]
        if len(logs) != 1:
            raise Gap("ambiguous_or_missing_token_credit")
        log = logs[0]
        decimals = client.rpc(
            c, "eth_call", [dict(to=asset, data="0x313ce567"), tx["blockNumber"]]
        )
        row.update(
            {
                "from": "0x" + log["topics"][1][-40:],
                "to": "0x" + log["topics"][2][-40:],
                "value": log["data"],
                "contractAddress": asset,
                "tokenSymbol": asset,
                "tokenDecimal": decimals,
                "logIndex": log["logIndex"],
            }
        )
    result = _row(c, row, asset)
    if not result:
        raise Gap("no_supported_credit")
    return _enrich(
        client, result, {**receipt, **{k: tx[k] for k in ("from", "to", "value")}}
    )


def _enrich(client, row, receipt):
    """Only collapse an event if this exact observed payment is its input."""
    from .dex_decoder import conversions
    from .live_bridges import MINTER, decode_receipt_logs, gap_details

    c, txid = row["chain_id"], row["tx_hash"]
    if (
        receipt["transactionHash"].lower() != txid
        or _int(receipt["status"]) != 1
        or _int(receipt["blockNumber"]) != row["block_number"]
    ):
        raise Gap("failed_or_inconsistent_receipt")
    if "transactionIndex" in receipt:
        row["transaction_index"] = _int(receipt["transactionIndex"])
    if row["leg_type"] == "native":
        if "value" not in receipt and receipt.get("logs"):
            tx = client.rpc(c, "eth_getTransactionByHash", [txid])
            if tx["blockHash"] != receipt["blockHash"] or tx["hash"].lower() != txid:
                raise Gap("failed_or_inconsistent_receipt")
            receipt = {**receipt, **{k: tx[k] for k in ("from", "to", "value")}}
        if receipt.get("logs") and (
            receipt["to"].lower() != row["to_address"]
            or receipt["from"].lower() != row["from_address"]
            or _int(receipt["value"]) != _int(row["raw_amount"])
        ):
            raise Gap("failed_or_inconsistent_receipt")
    elif (
        len(
            [
                log
                for log in _payment_logs(receipt, row)
                if _int(log["logIndex"]) == row["log_index"]
            ]
        )
        != 1
    ):
        raise Gap("failed_or_inconsistent_receipt")
    try:
        matches = conversions(receipt, c)
        for swap in matches:
            meta = swap["metadata"]
            if meta["input_log_index"] != row["log_index"] or any(
                swap[k] != row[k]
                for k in (
                    "raw_amount",
                    "from_address",
                    "asset",
                    "tx_hash",
                    "block_number",
                )
            ):
                continue
            for token in list(meta.get("unknown_decimals", [])):
                if token == row["asset"]:
                    decimals = row["decimals"]
                else:
                    decimals = _int(
                        client.rpc(
                            c,
                            "eth_call",
                            [dict(to=token, data="0x313ce567"), receipt["blockNumber"]],
                        )
                    )
                if decimals > 255:
                    raise Gap("invalid_token_decimals")
                if token == row["asset"]:
                    swap["decimals"] = decimals
                else:
                    meta["decimals_out"] = decimals
            meta.pop("unknown_decimals", None)
            return dict(
                swap,
                timestamp_utc=row["timestamp_utc"],
                transaction_index=row["transaction_index"],
            )
        if matches:
            client.failures.append(
                dict(chain_id=c, tx_hash=txid, reason="swap_asset_link_unverified")
            )
    except Gap as exc:
        # The payment still exists, but the router's general history cannot
        # establish who received the output of an ambiguous swap.
        row["swap_unresolved"] = True
        client.failures.append(dict(chain_id=c, tx_hash=txid, reason=str(exc)))
    try:
        legs = decode_receipt_logs(receipt, c)
        if legs:
            row["bridge_logs"] = [
                dict(
                    protocol=l.protocol,
                    direction=l.direction,
                    log_index=l.log_index,
                    correlation_key=l.correlation_key,
                    raw_amount=l.raw_amount,
                )
                for l in legs
            ]
            sources = [l for l in legs if l.direction == "source"]
            if len(sources) == 1:
                src = sources[0]
                payee = (
                    MINTER.get(c) if src.protocol == bc.PROTOCOL_CCTP else src.contract
                )
                if row["to_address"] != payee or (
                    src.raw_amount != row["raw_amount"]
                    and src.protocol != bc.PROTOCOL_OFT
                ):
                    client.failures.append(
                        dict(
                            chain_id=c,
                            tx_hash=txid,
                            reason="unresolved_bridge",
                            **gap_details(src),
                        )
                    )
                row["bridge_candidate"] = gap_details(src)
            elif sources:
                client.failures.append(
                    dict(chain_id=c, tx_hash=txid, reason="ambiguous_bridge_source")
                )
    except (Gap, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        client.failures.append(
            dict(chain_id=c, tx_hash=txid, reason="invalid_bridge_evidence")
        )
    return row


def _keys(t):
    yield _key(t)
    meta = t.get("metadata", {})
    for name in ("input_log_index", "output_log_index", "wrapped_log_index"):
        if name in meta:
            yield t["chain_id"], t["tx_hash"], meta[name]
    if "payment_log_index" in t:
        yield t["chain_id"], t["tx_hash"], t["payment_log_index"]


def _next(t):
    return (
        t["chain_id"],
        t["to_address"],
        t.get("metadata", {}).get("token_out", t["asset"]),
        t["block_number"],
    )


def _key(t):
    return (t["chain_id"], t["tx_hash"], t["log_index"])


def _across(client, row):
    """Treat the index as a locator. Verify both canonical emitters and receipts."""
    c = row["chain_id"]
    receipt = client.rpc(c, "eth_getTransactionReceipt", [row["tx_hash"]])
    if (
        _int(receipt["status"]) != 1
        or receipt["transactionHash"].lower() != row["tx_hash"]
    ):
        raise Gap("invalid_bridge_receipt")

    if _int(receipt["blockNumber"]) != row["block_number"]:
        raise Gap("bridge_block_mismatch")
    source_block = client.rpc(
        c, "eth_getBlockByNumber", [receipt["blockNumber"], False]
    )
    if (
        source_block["hash"] != receipt["blockHash"]
        or _utc(source_block["timestamp"]) != row["timestamp_utc"]
    ):
        raise Gap("bridge_clock_or_fork_mismatch")

    def legs(receipt, chain, topic):
        return [
            bc.extract_leg_from_log(log, chain)
            for log in receipt["logs"]
            if log["address"].lower() == SPOKES[chain]
            and log["topics"]
            and log["topics"][0].lower() in topic
            and not log.get("removed")
            and log["transactionHash"] == receipt["transactionHash"]
            and _int(log["blockNumber"]) == _int(receipt["blockNumber"])
            and log.get("blockHash", receipt["blockHash"]) == receipt["blockHash"]
        ]

    found = [
        leg
        for leg in legs(receipt, c, bc.ACROSS_DEPOSIT_TOPICS)
        if leg.sender == row["from_address"] and leg.raw_amount == row["raw_amount"]
    ]
    if len(found) != 1:
        raise Gap("unresolved_bridge")
    source = found[0]
    dest = source.dest_chain_id
    if dest not in SPOKES or dest == c:
        raise Gap("unsupported_bridge_destination")
    symbol = TOKENS.get((c, source.asset))
    if not symbol or row["asset"] != source.asset:
        raise Gap("unverified_bridge_unit")
    query = urllib.parse.urlencode(
        dict(originChainId=c, depositId=source.metadata["depositId"])
    )
    status = client.read("https://app.across.to/api/deposit/status?" + query)
    tx = status.get("fillTx") or status.get("fillTxHash")
    if not isinstance(tx, str) or not re.fullmatch(r"0x[a-fA-F0-9]{64}", tx):
        raise Gap("unresolved_bridge")
    fill = client.rpc(dest, "eth_getTransactionReceipt", [tx])
    if fill["transactionHash"].lower() != tx.lower() or _int(fill["status"]) != 1:
        raise Gap("invalid_bridge_receipt")
    matches = bc.correlate_legs([source], legs(fill, dest, bc.ACROSS_FILL_TOPICS))
    hop = matches.hops[0]
    if hop.status != "matched":
        raise Gap("unresolved_bridge")
    dst = hop.destination
    if (
        dst.metadata["depositor"] != source.sender
        or dst.metadata["inputToken"] != source.asset
        or dst.metadata["inputAmount"] != source.raw_amount
        or dst.recipient != source.recipient
        or dst.metadata["quotedOutputAmount"] != source.expected_amount
    ):
        raise Gap("inconsistent_across_relay")
    payment = [
        _int(log["logIndex"])
        for log in fill["logs"]
        if log["address"].lower() == dst.asset
        and len(log["topics"]) == 3
        and log["topics"][0].lower() == TRANSFER
        and log["topics"][2].lower() == "0x" + dst.recipient[2:].rjust(64, "0")
        and _int(log["data"]) == int(dst.raw_amount)
        and not log.get("removed")
        and log["transactionHash"].lower() == dst.tx
        and log["blockHash"] == fill["blockHash"]
    ]
    if len(payment) > 1:
        raise Gap("ambiguous_across_payment")
    if TOKENS.get((dest, dst.asset)) != symbol or int(dst.raw_amount) > int(
        source.raw_amount
    ):
        raise Gap("unverified_bridge_unit")
    block = client.rpc(dest, "eth_getBlockByNumber", [fill["blockNumber"], False])
    if (
        block["hash"] != fill["blockHash"]
        or _utc(block["timestamp"]) < row["timestamp_utc"]
    ):
        raise Gap("bridge_clock_or_fork_mismatch")
    meta = dict(
        bridge_correlation_id=source.correlation_key,
        bridge_protocol=source.protocol,
        bridge_recipient=dst.recipient,
        source_chain_id=c,
        dest_chain_id=dest,
        dest_asset=dst.asset,
    )
    row.update(
        meta,
        leg_type="bridge_out",
        bridge_contract=source.contract,
        bridge_log_index=source.log_index,
    )
    return dict(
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
        asset=dst.asset,
        asset_symbol=symbol,
        decimals=row["decimals"],
        raw_amount=dst.raw_amount,
        bridge_contract=dst.contract,
        payment_log_index=payment[0] if payment else dst.log_index,
    )


def _walk(
    client, seeds, rows, labels, gaps, frontier, hops, limit, end, emit, correlate=True
):
    seen = {key for t in seeds + rows for key in _keys(t)}
    visited = set()
    checked_bridges = set()

    def warn(reason, c, address):
        gap = dict(reason=reason, chain_id=c, address=address)
        if gap not in gaps:
            gaps.append(gap)
            emit("gap_recorded", gap)

    def checkpoint():
        for failure in client.failures:
            if failure not in gaps:
                gaps.append(failure)
                emit("gap_recorded", failure)
        dag = build_dag(
            seeds, rows, labels=labels, gaps=gaps, mode="live", max_hops=limit
        )
        emit("dag_updated", {"dag": dag})
        return dag

    dag = checkpoint()
    for hop in range(hops):
        if not frontier or client.cancelled():
            break
        emit("hop_started", dict(hop=hop + 1, budget_remaining=client.remaining))
        following = []
        for c, address, asset, start in frontier:
            if client.cancelled():
                break
            cls = labels.get((c, address), {}).get("entity_class")
            if cls in ("cex_hot_wallet", "cex_deposit", "mixer"):
                continue
            candidates = [
                row
                for row in seeds + rows
                if row["chain_id"] == c
                and row["to_address"] == address
                and row["asset"] == asset
                and row.get("leg_type") not in ("bridge_out", "dex_swap")
                and (row.get("bridge_candidate") or address == SPOKES.get(c))
            ]
            if candidates or cls == "bridge":
                from .live_bridges import continue_bridge

                if not candidates and any(
                    t.get("leg_type") == "bridge_out"
                    and (t["chain_id"], t["to_address"], t["asset"])
                    == (c, address, asset)
                    for t in seeds + rows
                ):
                    continue
                if not correlate or not candidates:
                    warn(
                        "unresolved_bridge"
                        if correlate
                        else "bridge_correlation_disabled",
                        c,
                        address,
                    )
                    continue
                for observed in candidates:
                    if _key(observed) in checked_bridges:
                        continue
                    checked_bridges.add(_key(observed))
                    if len(rows) >= 2500:
                        warn("transfer_limit", c, address)
                        break
                    try:
                        proposed = dict(observed)
                        inbound = (
                            _across if address == SPOKES.get(c) else continue_bridge
                        )(client, proposed)
                        if any(key in seen for key in _keys(inbound)):
                            raise Gap("duplicate_bridge_payout")
                        observed.update(proposed)
                        seen.update(_keys(observed))
                        seen.update(_keys(inbound))
                        rows.append(inbound)
                        following.append(_next(inbound))
                        emit(
                            "bridge_correlated",
                            dict(
                                tx_hash=inbound["tx_hash"], chain_id=inbound["chain_id"]
                            ),
                        )
                    except (
                        Gap,
                        TypeError,
                        KeyError,
                        ValueError,
                        AttributeError,
                        OverflowError,
                        IndexError,
                    ) as exc:
                        gap = dict(
                            chain_id=c,
                            tx_hash=observed["tx_hash"],
                            address=address,
                            reason="unresolved_bridge",
                            detail=str(exc)
                            if isinstance(exc, Gap)
                            else "invalid_bridge_record",
                            **observed.get("bridge_candidate", {}),
                        )
                        if gap not in gaps:
                            gaps.append(gap)
                            emit("gap_recorded", gap)
                continue
            if (c, address, asset) in visited:
                continue
            visited.add((c, address, asset))
            warn(
                "missing_internal_trace"
                if not asset.startswith("0x")
                else "prior_balance_unknown",
                c,
                address,
            )
            try:
                page, full = client.history(
                    c, address, asset, start, end if c == seeds[0]["chain_id"] else None
                )
                if full:
                    warn("truncated_page", c, address)
                for raw in page:
                    t = _row(c, raw, asset)
                    if (
                        not t
                        or _key(t) in seen
                        or t["block_number"] < start
                        or (
                            end
                            and c == seeds[0]["chain_id"]
                            and t["block_number"] > end
                        )
                    ):
                        continue
                    if address not in (t["from_address"], t["to_address"]):
                        continue
                    if len(rows) >= 2500:
                        warn("transfer_limit", c, address)
                        break
                    if t["from_address"] == address:
                        try:
                            receipt = client.rpc(
                                c, "eth_getTransactionReceipt", [t["tx_hash"]]
                            )
                            t = _enrich(client, t, receipt)
                        except Gap as exc:
                            warn(str(exc), c, address)
                            if str(exc) == "failed_or_inconsistent_receipt":
                                continue
                        except (
                            TypeError,
                            KeyError,
                            ValueError,
                            AttributeError,
                            OverflowError,
                        ):
                            warn("invalid_provider_receipt", c, address)
                            continue
                    if any(key in seen for key in _keys(t)):
                        warn("duplicate_transfer_evidence", c, address)
                        continue
                    seen.update(_keys(t))
                    rows.append(t)
                    if t["from_address"] == address and not t.get("swap_unresolved"):
                        following.append(_next(t))
                        emit(
                            "node_discovered",
                            dict(address=t["to_address"], chain_id=c, hop=hop + 1),
                        )
            except Gap as exc:
                warn(str(exc), c, address)
            except (TypeError, KeyError, ValueError, AttributeError, OverflowError):
                warn("invalid_provider_record", c, address)
        dag = checkpoint()
        active = {(n["chain_id"], n["address"]) for n in dag["nodes"]}
        frontier = [item for item in following if item[:2] in active]
    emit("budget_updated", dict(budget_remaining=client.remaining))
    return dag


def run_live(request, emit, cancelled, *, client=None, labels=None):
    c = request["chain_id"]
    hops = request.get("max_hops", 4)
    if (
        type(c) is not int
        or c not in CHAINS
        or type(hops) is not int
        or not 1 <= hops <= 12
    ):
        raise ValueError("chain or hops")
    client = client or Client(request.get("max_budget", 100), cancelled)
    tx = request.get("tx_hash")
    address = request.get("address")
    end = request.get("through_block")
    if bool(tx) == bool(address) or not re.fullmatch(
        "0x[0-9a-fA-F]{" + str(64 if tx else 40) + "}", tx or address
    ):
        raise ValueError("one seed required")
    if end is not None and (type(end) is not int or end < 1):
        raise ValueError("through_block")
    asset = request.get("asset") or NETWORKS[c].native
    if asset in ("native", NETWORKS[c].native):
        asset = NETWORKS[c].native
    elif re.fullmatch("0x[0-9a-fA-F]{40}", asset):
        asset = asset.lower()
    else:
        raise ValueError("asset must be native or a token address")
    gaps = []
    try:
        if tx:
            seed = _transaction(client, c, tx.lower(), asset)
        else:
            page, full = client.history(c, address.lower(), asset, 0, end)
            if full:
                gaps.append(
                    dict(chain_id=c, address=address.lower(), reason="truncated_page")
                )
            seed = next(
                (
                    t
                    for raw in page
                    if (t := _row(c, raw, asset)) and t["to_address"] == address.lower()
                ),
                None,
            )
            if not seed:
                raise Gap("no_observed_inbound_credit")
            if client.remaining > 1:
                try:
                    seed = _enrich(
                        client,
                        seed,
                        client.rpc(c, "eth_getTransactionReceipt", [seed["tx_hash"]]),
                    )
                except Gap as exc:
                    if str(exc) == "failed_or_inconsistent_receipt":
                        raise
                    gaps.append(dict(chain_id=c, address=address, reason=str(exc)))
            gaps.append(
                dict(
                    chain_id=c,
                    address=address.lower(),
                    reason="address_seed_first_observed_inbound_only",
                )
            )
        if end and seed["block_number"] > end:
            raise Gap("seed_after_cutoff")
    except (Gap, KeyError, ValueError, TypeError, AttributeError, OverflowError) as exc:
        gap = dict(
            chain_id=c,
            reason=str(exc) if isinstance(exc, Gap) else "invalid_provider_record",
            address=address or "",
            tx_hash=tx,
        )
        emit("gap_recorded", gap)
        emit("budget_updated", dict(budget_remaining=client.remaining))
        return build_dag(
            [], [], gaps=gaps + client.failures + [gap], mode="live", max_hops=hops
        )
    seed.update(seed_id="seed-" + seed["tx_hash"], through_block=end)
    return _walk(
        client,
        [seed],
        [],
        labels
        if labels is not None
        else load_labels(os.getenv("BLOCKDAWG_LABELS_CSV")),
        gaps,
        [] if seed.get("swap_unresolved") else [_next(seed)],
        hops,
        hops,
        end,
        emit,
    )


def expand_node(
    dag, node_id, additional_hops, correlate_bridges, budget, emit, cancelled
):
    client = Client(budget, cancelled)
    if (
        type(additional_hops) is not int
        or additional_hops not in (1, 2)
        or type(correlate_bridges) is not bool
    ):
        raise ValueError("expansion options")
    if pin(dag) != dag:
        raise ValueError("DAG pin")
    node = next((n for n in dag["nodes"] if n["node_id"] == node_id), None)
    if not node:
        raise ValueError("unknown node")
    tape = dag["tape"]
    limit = min(64, tape["max_hops"] + additional_hops)
    if dag["mode"] != "live":
        emit("hop_started", {"node_id": node_id, "hop": limit})
        # Recompute against the complete saved tape, then admit only newly
        # reachable legs downstream of the selected epoch. Clean context stays.
        candidate = replay_dag(dict(tape, max_hops=limit, deferred=[]))
        visible = {_key(e) for e in dag["edges"]}
        possible = {_key(e) for e in candidate["edges"]}
        frontier = {node_id}
        for _ in range(additional_hops):
            reached = set()
            for edge in candidate["edges"]:
                if edge["source_node_id"] not in frontier:
                    continue
                if not correlate_bridges and edge["leg_type"] == "bridge_in":
                    continue
                if _key(edge) not in visible:
                    if not client.remaining or cancelled():
                        break
                    client.remaining -= 1
                    visible.add(_key(edge))
                    emit("node_discovered", {"node_id": edge["target_node_id"]})
                reached.add(edge["target_node_id"])
            frontier = reached
        deferred = [
            digest(r) for r in tape["transfers"] if _key(r) in possible - visible
        ]
        result = replay_dag(
            dict(
                tape,
                max_hops=limit,
                deferred=deferred,
                expanded_nodes=sorted(set(tape.get("expanded_nodes", [])) | {node_id}),
            )
        )
        emit("dag_updated", {"dag": result})
        emit("budget_updated", dict(budget_remaining=client.remaining))
        return result
    labels = {
        (int(k.split(":")[0]), k.split(":")[1]): v for k, v in tape["labels"].items()
    }
    labels = {**load_labels(os.getenv("BLOCKDAWG_LABELS_CSV")), **labels}
    start = min(
        e["block_number"]
        for e in dag["edges"]
        if node_id in (e["source_node_id"], e["target_node_id"])
    )
    frontier = [(node["chain_id"], node["address"], node["metadata"]["asset"], start)]
    return _walk(
        client,
        [dict(s) for s in tape["seeds"]],
        [dict(t) for t in tape["transfers"]],
        labels,
        list(tape["gaps"]),
        frontier,
        additional_hops,
        limit,
        tape["seeds"][0].get("through_block"),
        emit,
        correlate_bridges,
    )
