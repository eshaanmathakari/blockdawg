# Reviewing separate historical incident selections

**Do not sum shares or amounts from separate traces.** Two credits can converge on one payment. Prefer a single incident manifest with one cutoff and the shared allocation queue. The incident writer checks consumption of input and return locations across credits. This bounds its heuristic allocation, without proving provenance.

To check previously saved Ethereum incident reports together, run this offline command from the repository root with Python 3.12. Store inputs and results outside Git.

    python3 -B tracer/cli.py --capacity --root "$PRIVATE_DIR" --pin "$REVIEW_SHA256" > "$NEW_OUTPUT"

The reviewer supplies the trusted SHA256 of the exact bytes of review.json. Pin the complete selection before comparison. Input paths are fixed. URLs are never fetched. The command has no live mode. A minimal manifest layout follows. Replace every placeholder with a lowercase SHA256 of the corresponding file.

    {
      "version": "payment-inputs/1",
      "reports": ["digest of 001.json", "digest of 002.json"],
      "history": ["digest of compressed history/00001.gz"],
      "exchange": null
    }

- Supply a joint incident-credits/1 report or up to 64 separate reports for one incident, numbered in order. Include at least two original credits. Use distinct receipt-backed seed transactions. One credit may generate many allocation rows for one payment. Repeating its report is invalid.
- List the complete ordered tape of up to 5,000 numbered gzip files. Pin the compressed bytes. Each file or decoded record is limited to 40 MB and decoded inputs together to 128 MB. Include the dRPC chain probe, transaction and receipt records. Successful outer amounts and standard ERC-20 Transfer logs use the receipt position and exact raw units. Missing receipts and unsupported paths block acceptance. No address history or service label is inferred.
- For optional native-to-token evidence, pin exchange.json in exchange. Use the exchange-receipts/1 registry and records described in exchange_check.py with a complete successful receipt, full call records, a single supported pool exchange and one exact output transfer to the payer. Use a separately approved registry. This check uses the full-receipt pool profile, without claiming two independent sources. Transfer-only projections, token-to-native conversions, partial inputs, ambiguous output reuse and unsupported internal ordinals cannot release converted capacity. See test_capacity.py for synthetic examples.

## Interpretation

Every debit is keyed by chain, transaction and canonical location. Claims in raw payment units are grouped by original credit before comparison. Index aliases cannot mint extra capacity. The verifier checks successive transaction positions, per-credit available units and the single spend limit. A payment can be shared if the submissions fit. The same transaction cannot fund a later debit in itself. The review does not redistribute contested payments. It never sums different assets or repeated hops into a scalar. combinedAmount is always null.

Exit 0 means the submitted movements fit these bounds. It does not certify fees, opening funds, completeness, disjoint coin provenance, labels or terminal totals. Exit 2 means the entire proposed combination is held. No payments are accepted, and unresolvedByAsset lists the full selected principal by original raw unit pending review. Excess and receipt fields describe the submitted movement even on hold. A missing observation cannot be interpreted as a zero balance. Exit 1 means invalid input, no JSON result. The existing independent history and fee checkers remain necessary.

Run the synthetic controls with

    python3 -B -m unittest discover -s tracer -p test_capacity.py
