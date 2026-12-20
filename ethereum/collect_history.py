"""Acquire a bounded Ethereum history for a previously reviewed historical anchor."""
import argparse
import json
from pathlib import Path

from history import acquire, digest, scope
from report import encode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anchor", required=True, type=Path)
    parser.add_argument("--window", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    anchor = json.loads(args.anchor.read_text())
    query = json.loads(args.window.read_text())
    scope(anchor, query)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)

    def checkpoint(tape):
        temp = args.out / "pending.json"
        temp.write_text(encode(tape))
        temp.replace(args.out / "history.json")
        last = list(tape["reads"])[-1]
        r = tape["reads"][last]
        print(len(tape["reads"]), last, r.get("http"), r.get("error", "ok"), flush=True)

    data = acquire(anchor, query, checkpoint)
    print("Capture SHA256", digest(data))
    print("Acquisition only. Run onward.py to evaluate coverage and corroborate movements.")


if __name__ == "__main__":
    main()
