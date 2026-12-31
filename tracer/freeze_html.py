"""Script-free, escaped printable packet."""

import html, json


def render_html(packet):
    esc = html.escape
    rows = []
    for r in packet["exchange_requests"]:
        rows.append(
            "<h2>"
            + esc(r["service_name"])
            + "</h2><p>"
            + esc(r["outreach_template_body"])
            + "</p><table><thead><tr><th>UTC</th><th>Transaction</th><th>Asset</th><th>Raw amount</th><th>FIFO</th><th>Haircut</th></tr></thead><tbody>"
            + "".join(
                "<tr>"
                + "".join(
                    "<td>" + esc(str(v)) + "</td>"
                    for v in (
                        d["timestamp_utc"],
                        d["tx_hash"],
                        d["asset_symbol"],
                        d["raw_amount"],
                        d["fifo_attributed_raw"],
                        d["haircut_attributed_raw"],
                    )
                )
                + "</tr>"
                for d in r["deposits"]
            )
            + "</tbody></table>"
        )
    body = (
        "<h1>Freeze packet</h1><p>"
        + esc(packet["packet_id"])
        + "<br>SHA-256 "
        + esc(packet["packet_sha256"])
        + "</p><pre>"
        + esc(json.dumps(packet["incident_summary"], indent=2))
        + "</pre>"
        + "".join(rows)
        + "<h2>Methodology</h2><p>"
        + esc(packet["methodology_disclaimer"])
        + "</p>"
    )
    return (
        '<!doctype html><html><meta charset="utf-8"><title>Freeze packet</title><style>body{font:14px system-ui;margin:3rem;color:#112638;overflow-wrap:anywhere}pre,p{white-space:pre-wrap}table{width:100%;table-layout:fixed;border-collapse:collapse}td,th{border:1px solid #abc;padding:6px}h2{break-after:avoid}@media print{body{margin:0;font-size:10pt}tr{break-inside:avoid}}</style><body>'
        + body
        + "</body></html>\n"
    )
