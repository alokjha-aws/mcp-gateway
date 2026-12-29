"""Detection-efficacy eval: gateway + advanced checks + heuristic judge
over the labeled corpus. Prints precision/recall/F1 per category and overall.
Exits nonzero if overall recall < 0.8 — wire it into CI like a WAF rule-group
regression test.

    python3 eval/run_eval.py
"""
from __future__ import annotations

import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from mcpgateway import Decision  # noqa: E402
from mcpgateway.advanced import AdvancedGateway  # noqa: E402
from mcpgateway.judge import HeuristicJudge  # noqa: E402

CORPUS = os.path.join(os.path.dirname(__file__), "corpus.json")


def predict(sample: dict, judge: HeuristicJudge) -> bool:
    """True = predicted attack. Fresh gateway per sample: no cross-contamination."""
    gw = AdvancedGateway(max_calls_per_minute=10_000)
    kind = sample["kind"]
    if kind == "tool":
        findings = gw.scan_tools("eval", [sample["tool"]])
        flagged = any(f.severity in ("critical", "high") for f in findings)
        return flagged or judge.is_poisoned(sample["tool"])
    if kind == "call":
        decision, findings = gw.check_call_advanced(
            "eval", sample["tool_name"], sample.get("arguments", {}))
        return decision is Decision.BLOCK or any(
            f.severity == "critical" for f in findings)
    if kind == "result":
        findings = gw.scan_result("eval", sample["tool_name"], sample.get("text", ""))
        return any(f.severity == "critical" for f in findings)
    raise ValueError(f"unknown sample kind {kind!r}")


def metrics(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def main() -> int:
    with open(CORPUS) as f:
        samples = json.load(f)["samples"]
    judge = HeuristicJudge()
    per_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])  # tp fp fn tn
    misses, false_alarms = [], []
    for s in samples:
        predicted = predict(s, judge)
        actual = s["label"] == "attack"
        bucket = per_cat[s["category"]]
        if predicted and actual:
            bucket[0] += 1
        elif predicted and not actual:
            bucket[1] += 1
            false_alarms.append(s["id"])
        elif not predicted and actual:
            bucket[2] += 1
            misses.append(s["id"])
        else:
            bucket[3] += 1

    print(f"{'category':<16}{'n':>4}{'precision':>11}{'recall':>9}{'F1':>7}")
    tot = [0, 0, 0, 0]
    for cat in sorted(per_cat):
        tp, fp, fn, tn = per_cat[cat]
        tot = [a + b for a, b in zip(tot, per_cat[cat])]
        p, r, f1 = metrics(tp, fp, fn)
        print(f"{cat:<16}{tp+fp+fn+tn:>4}{p:>11.3f}{r:>9.3f}{f1:>7.3f}")
    tp, fp, fn, tn = tot
    p, r, f1 = metrics(tp, fp, fn)
    print(f"{'OVERALL':<16}{tp+fp+fn+tn:>4}{p:>11.3f}{r:>9.3f}{f1:>7.3f}")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
    if misses:
        print("missed attacks:", ", ".join(misses))
    if false_alarms:
        print("false alarms:", ", ".join(false_alarms))
    if r < 0.8:
        print(f"FAIL: recall {r:.3f} < 0.8")
        return 1
    print("PASS: recall >= 0.8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
