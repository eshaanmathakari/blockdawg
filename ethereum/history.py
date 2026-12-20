"""Single-hop address index discovery. Only fixed public endpoints and historical windows."""
import hashlib
from collections import defaultdict
from urllib.parse import urlencode

from capture import ROUTE, TX, Reader, pick, receipt
from evidence import addr, analyze, pair, qty, require, word
from report import encode

URLS = {"routescan": ROUTE, "blockscout": "https://eth.blockscout.com/api?"}
PAGE_SIZE, PAGES, MAX_TX, MAX_CALLS = 4, 4, 6, 48
MAX_SPAN, MIN_AGE = 2048, 50400
FIELDS = ("hash blockNumber blockHash transactionIndex from to value contractAddress logIndex "
          "isError txreceipt_status gasUsed gasPrice")
BAD = (ValueError, TypeError, KeyError, IndexError, AttributeError)


def digest(data):
    return hashlib.sha256(encode(data).encode()).hexdigest()


def scope(anchor, query):
    require(set(query) == {"start", "end", "hops", "token"}, "explicit range required")
    start, end = query["start"], query["end"]
    require(type(start) is type(end) is int and 0 < start <= end < start + MAX_SPAN,
            "invalid or excessive range")
    require(type(query["hops"]) is int and query["hops"] == 1, "one hop only")
    if query["token"] is not None:
        require(addr(query["token"]) == query["token"], "invalid token")
    require(anchor["mode"] == "public-rpc", "verified public capture required")
    r = analyze(anchor)
    require(not r["issues"] and len(anchor["records"]) == 1, "unverified seed")
    require(any(x["relation"] == "seed credit" and int(x["raw"]) > 0 for x in r["ledger"]),
            "seed must credit focus")
    require(start == r["cutoff"]["block"], "range must begin at seed block")
    return r


def streams(query):
    return ["txlist"] + (["tokentx"] if query["token"] else [])


def page_params(query, focus, stream, i):
    params = dict(module="account", action=stream, address=focus, startblock=query["start"],
                  endblock=query["end"], page=i, offset=PAGE_SIZE, sort="asc")
    if stream == "tokentx":
        params["contractaddress"] = query["token"]
    return params


class PublicHistory(Reader):
    limit = MAX_CALLS

    def extra_read(self, method, params):
        require(method in {"history." + k for k in URLS}, "unsupported read")
        require(params["module"] == "account" and params["action"] in ("txlist", "tokentx"),
                "unsupported history")
        return URLS[method.split(".")[1]] + urlencode(params)


def history_page(rows):
    require(isinstance(rows, list) and len(rows) <= PAGE_SIZE, "oversize history page")
    return [pick(x, FIELDS) for x in rows]


def page_key(host, stream, i):
    return f"{host}.{stream}.{i}"


def parse(stream, item, query, focus):
    height, h = qty(item["blockNumber"]), word(item["hash"])
    require(query["start"] <= height <= query["end"], "out-of-window history")
    require(focus in pair(item), "unrelated history")
    asset = "ETH" if stream == "txlist" else addr(item["contractAddress"])
    require(asset == "ETH" or asset == query["token"], "wrong contract")
    return (height, h, asset, *pair(item), qty(item["value"]))


def pages(tape, host, stream, focus):
    """Return the usable prefix, its conservative last whole block and any gap."""
    query = tape["query"]
    prior = query["start"] - 1
    found, hashes, signatures = [], set(), set()
    for i in range(1, PAGES + 1):
        key = page_key(host, stream, i)
        record = tape["reads"].get(key)
        if record is None or record.get("value") is None:
            return found, prior, key + " missing page"
        try:
            params = page_params(query, focus, stream, i)
            require(record["params"] == params and record["url"] == URLS[host] + urlencode(params)
                    and record["method"] == "history." + host, "wrong page parameters")
            require(record.get("http") == 200 and not record.get("error"), "page unavailable")
            page = history_page(record["value"])
            sig = digest(page)
            require(sig not in signatures, "stalled page")
            signatures.add(sig)
            for x in page:
                key_tuple = parse(stream, x, query, focus)
                height, h = key_tuple[:2]
                require(not found or height >= found[-1][0][0], "history out of order")
                if stream == "txlist":
                    if h in hashes:
                        # Preserve both observations for conflict handling. No duplicate can
                        # silently override an earlier amount, position or block hash.
                        found.append((key_tuple, x, key))
                        raise ValueError("duplicate transaction")
                    hashes.add(h)
                elif x.get("logIndex") is not None:
                    identity = (h, qty(x["logIndex"]))
                    if identity in hashes:
                        found.append((key_tuple, x, key))
                        raise ValueError("duplicate log")
                    hashes.add(identity)
                found.append((key_tuple, x, key))
            if len(page) < PAGE_SIZE:
                require(not any(page_key(host, stream, j) in tape["reads"] for j in range(i+1, PAGES+1)),
                        "page after terminal response")
                return found, query["end"], None
            prior = found[-1][0][0] - 1
        except BAD as exc:
            msg = str(exc) if type(exc) is ValueError else "malformed page"
            return found, query["start"] - 1, key + " " + msg
    return found, prior, key + " page cap"


def discover_history(tape, seed):
    query, focus = tape["query"], seed["scope"]["focus"]
    grouped = defaultdict(list)
    limits, issues = {}, []
    for stream in streams(query):
        for host in URLS:
            rows, last, error = pages(tape, host, stream, focus)
            # A terminal response omitting a known seed cannot establish coverage.
            if stream == "txlist" and last >= query["start"]:
                outer = tape["anchor"]["records"][0]["tx"]
                if focus in pair(outer):
                    expected = (query["start"], seed["scope"]["tx"], "ETH",
                                *pair(outer), qty(outer["value"]))
                    if not any(k == expected for k, _, _ in rows):
                        issues.append(host + " missing or conflicting anchor")
                        last = query["start"] - 1
            limits[host + "." + stream] = last
            if error:
                issues.append(error)
            for item in rows:
                if item[0][1] != seed["scope"]["tx"]:
                    grouped[item[0][1]].append(item)

    def priority(h):
        group = grouped[h]
        tier = min((0 if k[2] == "ETH" else 1) if k[3] == focus and k[4] != focus and k[5]
                   else 2 for k, _, _ in group)
        return (tier, min(k[0] for k, _, _ in group),
                min((qty(x["transactionIndex"]) for _, x, _ in group
                     if str(x.get("transactionIndex", "")).isdigit()), default=2**256), h)

    return grouped, sorted(grouped, key=priority), limits, issues


def acquire(anchor, query, checkpoint, reader=None):
    seed = scope(anchor, query)
    client = reader or PublicHistory()
    tape = dict(anchor=anchor, query=query, reads=client.records, format="history-v1")

    def read(key, method, params, project=lambda x: x):
        value = client.read(key, method, params, project)
        client.records[key]["value"] = value
        checkpoint(tape)
        return value

    def block(name, tag, membership=False):
        fields = "number hash" + (" transactions" if membership else "")
        return read(name, "eth_getBlockByNumber", [tag, False], lambda b: pick(b, fields))

    if read("chain", "eth_chainId", []) != "0x1":
        return tape
    final = block("final", "finalized")
    start, end = query["start"], query["end"]
    try:
        require(word(final["hash"]) and qty(final["number"]) >= end + MIN_AGE)
        first = block("seedBlock", hex(start), True)
        require(qty(first["number"]) == start and first["hash"] == seed["ledger"][0]["blockHash"]
                and first["transactions"][seed["cutoff"]["position"]] == seed["scope"]["tx"])
        begin = block("cutoffBefore", hex(end))
        require(qty(begin["number"]) == end and word(begin["hash"]))
    except BAD:
        return tape

    focus = seed["scope"]["focus"]
    for stream in streams(query):
        for host in URLS:
            for i in range(1, PAGES + 1):
                page = read(page_key(host, stream, i), "history." + host,
                            page_params(query, focus, stream, i), history_page)
                if page is None or len(page) < PAGE_SIZE:
                    break
                _, _, problem = pages(tape, host, stream, focus)
                if problem and not problem.endswith("missing page"):
                    break
    grouped, ordered, _, _ = discover_history(tape, seed)
    heights = set()
    for h in ordered[:MAX_TX]:
        height = grouped[h][0][0][0]
        read(h + ".tx", "eth_getTransactionByHash", [h], lambda x: pick(x, TX))
        read(h + ".receipt", "eth_getTransactionReceipt", [h], receipt)
        if height not in heights:
            heights.add(height)
            block(str(height) + ".canonical", hex(height), True)
    for height in sorted(heights):
        block(str(height) + ".again", hex(height))
    block("cutoffAfter", hex(end))
    return tape
