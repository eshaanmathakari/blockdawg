"""Prepare Ethereum service labels from a pinned MIT-licensed public CSV, offline."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re

REVISION = "d9b21aefeded56f7fce7208d6fa173d128526c1b"
CSV_SHA256 = "859a2b7bf88dde6ae02ca20425d9a5c814542c83da69eca893bab74464764e91"
ROOT = f"https://github.com/dawsbot/eth-labels/blob/{REVISION}/"
EXCHANGE = re.compile(
    r"(?:Kraken|Coinbase|OKX|Bitfinex|KuCoin|MEXC|FTX|Bitstamp|Gemini|Crypto\.com|Gate\.io|BitMart|Binance|Bittrex)"
    r"(?: \d+|: (?:Hot Wallet|Deposit)(?: \d+)?)"
)
MIXER = re.compile(r"Tornado\.Cash: (?:(?:0\.1|1|10|100) ETH|Proxy|Old Proxy|Router)")
BRIDGES = {"Arbitrum: Old Bridge", "Arbitrum: Bridge", "Optimism: DAI Bridge",
           "Optimism: Gateway", "Polygon: Agglayer Unified Bridge"}


def compile_labels(raw, date):
    if hashlib.sha256(raw).hexdigest() != CSV_SHA256:
        raise ValueError("Expected unmodified accounts.csv from revision " + REVISION)
    labels = {}
    for i, row in enumerate(csv.DictReader(io.StringIO(raw.decode("utf-8"))), 2):
        if row["chainId"] != "1":
            continue
        tag = row["nameTag"]
        if EXCHANGE.fullmatch(tag):
            category = "exchange"
        elif MIXER.fullmatch(tag):
            category = "mixer"
        elif tag in BRIDGES:
            category = "bridge"
        else:
            continue
        addr = row["address"].lower()
        if not re.fullmatch(r"0x[0-9a-f]{40}", addr):
            raise ValueError("Invalid address in label source")
        if addr in labels:
            continue
        labels[addr] = dict(category=category, source=ROOT+f"data/csv/accounts.csv#L{i}",
                            license=ROOT+"LICENSE", retrieved=date)
    return labels


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    args = parser.parse_args()
    labels = compile_labels(args.csv.read_bytes(), datetime.now(timezone.utc).date().isoformat())
    output = Path(__file__).with_name("labels.json")
    output.write_text(json.dumps(labels, sort_keys=True, indent=1)+"\n")
    print(len(labels), "local service labels ready")
