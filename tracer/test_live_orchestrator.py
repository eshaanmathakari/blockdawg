"""End-to-end synthetic bridge transcripts. No real-world provenance claims."""

import unittest

from tracer import bridge_correlate as bc
from tracer.dag_engine import replay_dag
from tracer.live_bridges import (
    MESSENGER,
    MINTER,
    OFT_POOLS,
    ROUTERS,
    TRANSFER_OUT,
    TRANSMITTER,
    _token,
)
from tracer.live_orchestrator import TRANSFER, run_live
from tracer.test_bridge_correlate import (
    addr,
    encode_cctp_burn_body,
    encode_dyn_bytes,
    hx32,
    make_cctp_burn_log,
    make_cctp_message_log,
    make_oft_received_log,
    make_oft_sent_log,
    make_thorchain_deposit_log,
    word_addr,
    word_uint,
)


def _transfer(event, idx, token, sender, recipient, amount):
    return dict(
        event,
        logIndex=hex(idx),
        address=token,
        topics=[TRANSFER, "0x" + word_addr(sender), "0x" + word_addr(recipient)],
        data=hx32(amount),
    )


def _receipt(event, logs):
    return dict(
        status="0x1",
        logs=logs,
        **{
            k: event[k]
            for k in ("transactionHash", "transactionIndex", "blockHash", "blockNumber")
        },
    )


class Transcript:
    remaining = 100

    def __init__(self, protocol):
        self.failures = []
        self.calls = []
        self.sender, self.recipient = addr(1), addr(2)
        self.asset = "ETH"
        if protocol == "cctp":
            self.asset = _token(1, "USDC")
            source = make_cctp_burn_log(
                123, self.asset, self.sender, 100, self.recipient, 6
            )
            source["address"] = MESSENGER[1]
            source["data"] = (
                source["data"][:-128] + word_addr(MESSENGER[8453]) + word_uint(0)
            )
            body = encode_cctp_burn_body(self.asset, self.recipient, 100, self.sender)
            payout = make_cctp_message_log(addr(3), 123, 0, MESSENGER[1], body)
            payout.update(address=TRANSMITTER[8453], blockHash=hx32(1200))
            self.deposit = _receipt(
                source,
                [
                    _transfer(source, 1, self.asset, self.sender, MINTER[1], 100),
                    _transfer(source, 2, self.asset, MINTER[1], addr(0), 100),
                    source,
                ],
            )
            self.fill = _receipt(
                payout,
                [
                    payout,
                    _transfer(
                        payout, 2, _token(8453, "USDC"), addr(0), self.recipient, 100
                    ),
                ],
            )
        elif protocol == "oft":
            source = make_oft_sent_log(
                55, self.sender, 30184, 100, 98, contract=OFT_POOLS[1, "ETH"]
            )
            payout = make_oft_received_log(
                55, self.recipient, 30101, 98, contract=OFT_POOLS[8453, "ETH"]
            )
            self.deposit, self.fill = (
                _receipt(source, [source]),
                _receipt(payout, [payout]),
            )
        else:
            source = make_thorchain_deposit_log(
                addr(10), addr(0), 100, f"=:BASE.ETH:{self.recipient}"
            )
            source.update(address=ROUTERS[1][0], blockHash=hx32(1000))
            memo = "OUT:" + source["transactionHash"][2:].upper()
            payout = dict(
                source,
                address=ROUTERS[8453][0],
                transactionHash=hx32(101),
                blockHash=hx32(1001),
                topics=[TRANSFER_OUT, hx32(10), "0x" + word_addr(self.recipient)],
                data="0x"
                + word_uint(0)
                + word_uint(97)
                + word_uint(96)
                + encode_dyn_bytes(memo.encode()),
            )
            self.deposit, self.fill = (
                _receipt(source, [source]),
                _receipt(payout, [payout]),
            )
        self.tx = dict(
            hash=source["transactionHash"],
            blockHash=source["blockHash"],
            blockNumber=source["blockNumber"],
            transactionIndex=source["transactionIndex"],
            to=source["address"],
            value="0x64" if self.asset == "ETH" else "0x0",
            **{"from": self.sender},
        )
        self.logs = [payout]

    def cancelled(self):
        return False

    def history(self, c, address, asset, start, end):
        self.calls.append((c, address, asset))
        return [], False

    def rpc(self, c, method, args):
        record = self.deposit if c == 1 else self.fill
        if method == "eth_getTransactionByHash":
            return self.tx
        if method == "eth_call":
            return "0x6"
        if method == "eth_getTransactionReceipt":
            return record
        if method == "eth_getBlockByNumber":
            return dict(
                hash=record["blockHash"],
                timestamp=1700000000 + (c != 1),
                number=record["blockNumber"],
            )
        if method == "eth_getLogs":
            query = args[0]
            assert 0 <= int(query["toBlock"], 16) - int(query["fromBlock"], 16) < 2000
            return self.logs
        raise AssertionError(method)

    def run(self):
        request = dict(chain_id=1, tx_hash=self.tx["hash"], asset=self.asset)
        return run_live(
            request, lambda *_: None, self.cancelled, client=self, labels={}
        )


class BridgeWalkTests(unittest.TestCase):
    def test_verified_mint_guid_and_router_continue_at_recipient(self):
        for protocol in ("cctp", "oft", "thorchain"):
            with self.subTest(protocol=protocol):
                client = Transcript(protocol)
                dag = client.run()
                self.assertEqual(
                    [e["leg_type"] for e in dag["edges"]],
                    ["bridge_out", "bridge_in"],
                    dag["summary"]["coverage_gaps"],
                )
                self.assertEqual(
                    client.calls,
                    [
                        (
                            8453,
                            client.recipient,
                            _token(8453, "USDC") if protocol == "cctp" else "ETH",
                        )
                    ],
                )
                self.assertTrue(all(e["bridge_correlated"] for e in dag["edges"]))
                self.assertEqual(dag, replay_dag(dag["tape"]))
                for method in ("fifo", "haircut"):
                    self.assertTrue(
                        dag["summary"]["conservation_check"][method + "_balanced"]
                    )

    def test_untrusted_receipt_or_unmatched_exit_stops(self):
        for protocol in ("cctp", "oft", "thorchain"):
            for error in ("spoof", "duplicate", "fork", "missing"):
                with self.subTest(protocol=protocol, error=error):
                    client = Transcript(protocol)
                    if error == "spoof":
                        client.logs[0]["address"] = addr(999)
                    elif error == "duplicate":
                        client.logs *= 2
                    elif error == "fork":
                        client.fill["blockHash"] = hx32(999)
                    else:
                        client.logs = []
                    dag = client.run()
                    self.assertTrue(dag["summary"]["unresolved_bridges"])
                    self.assertFalse(client.calls)
                    self.assertEqual(len(dag["edges"]), 1)

    def test_no_pair_on_nonce_alone_and_no_credit_without_mint(self):
        for error in ("domain", "mint", "amount", "recipient"):
            client = Transcript("cctp")
            event, mint = client.fill["logs"]
            if error == "domain":
                event["data"] = "0x" + word_uint(3) + event["data"][66:]
            elif error == "mint":
                client.fill["logs"].pop()
            elif error == "amount":
                mint["data"] = hx32(99)
            else:
                mint["topics"][2] = hx32(66)
            self.assertTrue(client.run()["summary"]["unresolved_bridges"])
            self.assertFalse(client.calls)

    def test_thorchain_requires_exact_inbound_memo(self):
        client = Transcript("thorchain")
        event = client.logs[0]
        event["data"] = event["data"].replace(
            client.tx["hash"][2:].upper().encode().hex(), b"f".hex() * 64
        )
        gaps = client.run()["summary"]["unresolved_bridges"]
        self.assertEqual(gaps[0]["memo"]["destAddress"], client.recipient)
        self.assertEqual(gaps[0]["target_address"], client.recipient)
        self.assertEqual(gaps[0]["destination_asset"], "ETH")

    def test_wrong_source_eid_rejected_even_when_guid_matches(self):
        client = Transcript("oft")
        event = client.logs[0]
        event["data"] = "0x" + word_uint(bc.CHAIN_ID_TO_LZ_EID[56]) + event["data"][66:]
        self.assertTrue(client.run()["summary"]["unresolved_bridges"])
        self.assertFalse(client.calls)
