#!/usr/bin/env python3
import json
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "data" / "jv_bench" / "jv_bench_evidence_pack.jsonl"
items = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
tp = [x for x in items if x["ground_truth_label"] == "TP"][0]
fp = [x for x in items if x["ground_truth_label"] == "FP"][0]

print("=== TP TARGET:", tp["target"], "=== len(C-base)=", len(tp["conditions"]["C-base"]), "len(C-trunc)=", len(tp["conditions"]["C-trunc"]))
print("Target in C-base?:", tp["target"].lower() in tp["conditions"]["C-base"].lower())
print("Target in C-trunc?:", tp["target"].lower() in tp["conditions"]["C-trunc"].lower())
print("C-trunc preview (first 900 chars):\n", tp["conditions"]["C-trunc"][:900])
print("\nC-trunc tail (last 500 chars):\n", tp["conditions"]["C-trunc"][-500:])

# Check across ALL 104 TPs and 104 FPs how many have target domain visible inside C-trunc!
tp_vis = sum(1 for x in items if x["ground_truth_label"] == "TP" and x["target"].lower() in x["conditions"]["C-trunc"].lower())
fp_vis = sum(1 for x in items if x["ground_truth_label"] == "FP" and x["target"].lower() in x["conditions"]["C-trunc"].lower())
print(f"\nAcross 208 items: TP target visible in C-trunc = {tp_vis}/104 | FP target visible in C-trunc = {fp_vis}/104")
