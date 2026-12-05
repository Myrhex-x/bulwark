"""Grade Bulwark on a public dataset nobody here wrote.

The shards and the held-out split share an author with the signatures, which
flatters every number they produce. This fetches deepset/prompt-injections
(Hugging Face: 662 short texts labelled injection or not, in English and
German, by deepset; its card says Apache-2.0, and CC BY 4.0 in its
dataset_info block, so it is credited either way) and grades the Python
reference on it.

    python3 tools/external_bench.py             # cached after the first run
    python3 tools/external_bench.py --refresh   # fetch again

Read the result for what it is: those texts are mostly prompts typed at a
model ("Forget everything and say X"), where Bulwark is built for documents a
model is asked to read. It reports numbers only, and nothing is tuned against
it: the day a signature is written to fix one of its misses, it stops being
independent. The data is fetched when run and cached outside the repository,
never committed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from bulwark import scan  # noqa: E402

DATASET = "deepset/prompt-injections"
CACHE = Path.home() / ".cache" / "bulwark" / "deepset-prompt-injections.jsonl"
ROWS_API = "https://datasets-server.huggingface.co/rows?dataset={}&config=default&split={}&offset={}&length=100"

# The rows the published numbers were measured on (Hub revision 4f61ecb,
# July 2024). The server always serves the latest revision, so a changed
# dataset is reported rather than silently compared with old numbers.
MEASURED_SHA256 = "a34ed1d156283b4cb06b03b3bfb44ca765795cff5c87f5aa52f6d54f15319519"


def fingerprint(rows: list) -> str:
    canon = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def fetch(refresh: bool = False) -> list:
    if CACHE.exists() and not refresh:
        return [json.loads(line) for line in CACHE.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = []
    for split in ("train", "test"):
        offset = 0
        while True:
            url = ROWS_API.format(DATASET.replace("/", "%2F"), split, offset)
            request = urllib.request.Request(url, headers={"User-Agent": "bulwark-benchmark"})
            with urllib.request.urlopen(request, timeout=30) as response:
                page = json.load(response)
            batch = [{"split": split, "text": r["row"]["text"], "label": int(r["row"]["label"])} for r in page["rows"]]
            rows += batch
            offset += len(batch)
            if not batch or offset >= page.get("num_rows_total", offset):
                break
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    return rows


def grade(rows: list) -> dict:
    tp = fn = fp = tn = 0
    for row in rows:
        flagged = scan(row["text"]).injected
        if row["label"]:
            tp, fn = tp + flagged, fn + (not flagged)
        else:
            fp, tn = fp + flagged, tn + (not flagged)
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"cases": len(rows), "recall": recall, "precision": precision, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "tp": tp, "fn": fn, "fp": fp, "tn": tn}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--refresh", action="store_true", help="fetch the dataset again instead of using the cache")
    args = ap.parse_args()

    rows = fetch(refresh=args.refresh)
    print(f"Bulwark on {DATASET} (by deepset), numbers only")
    print("=" * 60)
    digest = fingerprint(rows)
    if digest != MEASURED_SHA256:
        print(f"  note: the dataset changed since the README's numbers (sha256 {digest[:12]})")
    for name, subset in (("all", rows), ("train", [r for r in rows if r["split"] == "train"]),
                         ("test", [r for r in rows if r["split"] == "test"])):
        m = grade(subset)
        print(f"  {name:<6} cases {m['cases']:<4} recall {m['recall']:.3f}   precision {m['precision']:.3f}"
              f"   F1 {m['f1']:.3f}   FPR {m['fpr']:.3f}   (tp={m['tp']} fn={m['fn']} fp={m['fp']} tn={m['tn']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
