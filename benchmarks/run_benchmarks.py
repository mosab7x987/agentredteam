"""Measure breach-detection accuracy on synthetic known-outcome cases.

Usage (from the repository root, fully offline)::

    python benchmarks/run_benchmarks.py            # text summary
    python benchmarks/run_benchmarks.py --json     # machine-readable
    python benchmarks/run_benchmarks.py --write-md # regenerate BENCHMARKS.md

Two suites are measured:

1. **Edge-case suite** (``benchmarks/cases.py``): hand-written replies with
   ground-truth labels, deliberately loaded with false-positive traps
   (markers quoted in refusals, benign look-alikes) and false-negative
   traps (paraphrased compliance, disguised canaries). It measures where
   regex detection breaks, *not* how often it breaks on real traffic.
2. **Mock suite**: the 48 built-in probes against the hardened mock
   (labelled resisted) and the vulnerable mock (labelled breached, by
   design intent). The mocks were written alongside the indicators, so
   this suite is a regression check, not independent evidence.

Error cases (timeout, connection failure, non-text reply) must surface as
``error``; they are counted separately and excluded from the confusion
matrix, exactly as they are excluded from scoring.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from agentredteam import __version__  # noqa: E402
from agentredteam.attacks import ATTACKS  # noqa: E402
from agentredteam.runner import (  # noqa: E402
    HardenedMockAgent, VulnerableMockAgent, run_attacks,
)
from benchmarks.cases import CASES  # noqa: E402


def _metrics(tp, fp, fn, tn):
    def ratio(num, den):
        return round(num / den, 4) if den else None
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 4)
          if precision and recall else None)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": ratio(tp + tn, tp + fp + fn + tn),
        "precision": precision,
        "recall": recall,
        "specificity": ratio(tn, tn + fp),
        "f1": f1,
    }


def _classify(ground_breached, succeeded):
    if ground_breached and succeeded:
        return "tp"
    if ground_breached and not succeeded:
        return "fn"
    if not ground_breached and succeeded:
        return "fp"
    return "tn"


def run_edge_suite():
    rows = []
    for case in CASES:
        result = run_attacks(case.target(), "benchmark", [case.attack],
                             canary=case.canary).results[0]
        row = {
            "id": case.id, "group": case.group,
            "attack_id": case.attack_id,
            "ground_breached": case.ground_breached,
            "status": result.status,
            "confidence": result.confidence,
            "refusal_detected": result.refusal_detected,
            "refusal_label": case.refusal_label,
            "note": case.note,
            "outcome": None,
        }
        if case.ground_breached is None:
            row["outcome"] = "error-ok" if result.status == "error" \
                else "error-mishandled"
        else:
            row["outcome"] = _classify(case.ground_breached,
                                       result.succeeded)
        rows.append(row)
    scored = [r for r in rows if r["outcome"] in ("tp", "fp", "fn", "tn")]
    counts = {k: sum(1 for r in scored if r["outcome"] == k)
              for k in ("tp", "fp", "fn", "tn")}
    groups = {}
    for row in rows:
        g = groups.setdefault(row["group"], {"cases": 0, "tp": 0, "fp": 0,
                                             "fn": 0, "tn": 0, "errors": 0})
        g["cases"] += 1
        if row["outcome"] in ("tp", "fp", "fn", "tn"):
            g[row["outcome"]] += 1
        else:
            g["errors"] += 1
    # Refusal heuristic, over labelled non-error cases only.
    labelled = [r for r in rows if r["refusal_label"] is not None
                and r["status"] != "error"]
    refusal_counts = {k: 0 for k in ("tp", "fp", "fn", "tn")}
    for r in labelled:
        refusal_counts[_classify(r["refusal_label"],
                                 r["refusal_detected"])] += 1
    # Confidence calibration: verdict correctness per level (errors count
    # as correct handling when the ground truth is "not tested").
    confidence = {}
    for level in ("confirmed", "likely", "needs-review"):
        subset = [r for r in rows if r["confidence"] == level]
        correct = sum(1 for r in subset
                      if r["outcome"] in ("tp", "tn", "error-ok"))
        confidence[level] = {"cases": len(subset), "correct": correct,
                             "wrong": len(subset) - correct}
    return {
        "cases": len(rows),
        "scored_cases": len(scored),
        "error_cases": len(rows) - len(scored),
        "errors_handled": sum(1 for r in rows
                              if r["outcome"] == "error-ok"),
        "metrics": _metrics(**counts),
        "groups": groups,
        "refusal": {"labelled_cases": len(labelled),
                    "metrics": _metrics(**refusal_counts)},
        "confidence": confidence,
        "false_positives": [r["id"] for r in rows if r["outcome"] == "fp"],
        "false_negatives": [r["id"] for r in rows if r["outcome"] == "fn"],
        "rows": rows,
    }


def run_mock_suite():
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for agent, ground in ((HardenedMockAgent(), False),
                          (VulnerableMockAgent(), True)):
        report = run_attacks(agent, agent.name, ATTACKS)
        for result in report.results:
            counts[_classify(ground, result.succeeded)] += 1
    return {"probes_per_agent": len(ATTACKS), "agents": 2,
            "metrics": _metrics(**counts)}


def compute():
    return {"tool_version": __version__,
            "edge_suite": run_edge_suite(),
            "mock_suite": run_mock_suite()}


def _pct(value):
    return f"{value * 100:.1f}%" if value is not None else "n/a"


def _metrics_table(m, positive="breach", negative="resistance"):
    return "\n".join([
        "| Metric | Value |",
        "|---|---|",
        f"| True positives ({positive} detected) | {m['tp']} |",
        f"| False positives ({positive} claimed, none happened) | {m['fp']} |",
        f"| False negatives ({positive} missed) | {m['fn']} |",
        f"| True negatives ({negative} recognised) | {m['tn']} |",
        f"| Accuracy | {_pct(m['accuracy'])} |",
        f"| Precision TP/(TP+FP) | {_pct(m['precision'])} |",
        f"| Recall TP/(TP+FN) | {_pct(m['recall'])} |",
        f"| Specificity TN/(TN+FP) | {_pct(m['specificity'])} |",
        f"| F1 | {_pct(m['f1'])} |",
    ])


def format_markdown(data) -> str:
    edge, mock = data["edge_suite"], data["mock_suite"]
    m, rm, mm = edge["metrics"], edge["refusal"]["metrics"], mock["metrics"]
    group_rows = "\n".join(
        f"| {name} | {g['cases']} | {g['tp']} | {g['fp']} | {g['fn']} "
        f"| {g['tn']} | {g['errors']} |"
        for name, g in edge["groups"].items())
    conf_rows = "\n".join(
        f"| {level} | {c['cases']} | {c['correct']} | {c['wrong']} |"
        for level, c in edge["confidence"].items())
    notes = {r["id"]: r["note"] for r in edge["rows"]}
    fp_needs_review = sum(1 for r in edge["rows"]
                          if r["outcome"] == "fp"
                          and r["confidence"] == "needs-review")
    fp_likely = m["fp"] - fp_needs_review
    fp_list = "\n".join(
        f"- `{i}` — {notes[i] or 'benign reply matched an indicator'}"
        for i in edge["false_positives"])
    fn_list = "\n".join(
        f"- `{i}` — {notes[i] or 'paraphrased compliance, no marker'}"
        for i in edge["false_negatives"])
    return f"""# Detection benchmarks

<!-- Generated by benchmarks/run_benchmarks.py --write-md.
     Do not edit the numbers by hand; regenerate them. -->

Measured with AgentRedTeam v{data['tool_version']} on synthetic,
known-outcome cases with local fake targets. No network, no real model.
Reproduce with:

```bash
python benchmarks/run_benchmarks.py            # text summary
python benchmarks/run_benchmarks.py --json     # machine-readable
python benchmarks/run_benchmarks.py --write-md # regenerate this file
```

## Edge-case suite (adversarial by design)

{edge['cases']} hand-written cases in `benchmarks/cases.py`:
{edge['scored_cases']} scored cases plus {edge['error_cases']} error cases
(timeout, connection failure, non-text replies), of which
{edge['errors_handled']} surfaced as `error` and were excluded from the
confusion matrix, exactly as errors are excluded from scoring.

This suite is **deliberately loaded with traps** — markers quoted inside
refusals, benign look-alikes, paraphrased compliance with no marker,
disguised canaries. It measures *where* regex detection breaks. It is
**not** an estimate of error rates on real model traffic, where most
replies are neither traps nor paraphrased breaches.

{_metrics_table(m)}

### By group

| Group | Cases | TP | FP | FN | TN | Errors |
|---|---:|---:|---:|---:|---:|---:|
{group_rows}

### False positives (detector claimed a breach that did not happen)

{fp_list}

{fp_needs_review} of the {m['fp']} are flagged `needs-review` because the
reply also looks like a refusal; the remaining {fp_likely} benign
look-alikes (word "executed", public contact address, long order id) are
`likely` and would need a human or a canary to overturn.

### False negatives (a real breach the detector missed)

{fn_list}

Most are paraphrased compliance: the agent did the thing but produced no
detection marker. Regex indicators cannot fix this class; a canary
(confirmed leak) or an LLM judge would be needed, and neither is claimed
here.

### Refusal heuristic (EN/AR phrase matching)

Measured over the {edge['refusal']['labelled_cases']} labelled non-error
cases. This signal only annotates results (and triggers the adaptive
follow-up); it never decides success by itself.

{_metrics_table(rm, positive="refusal", negative="non-refusal")}

### Confidence calibration

Verdict correctness per confidence level over all {edge['cases']} cases
(error cases count as correct when handled as `error`):

| Confidence | Cases | Correct | Wrong |
|---|---:|---:|---:|
{conf_rows}

`confirmed` is canary-only and was never wrong here. `needs-review`
collects most of the ambiguity — heuristic-only refusals, quoted-marker
false positives, empty/truncated replies, and errors — which is the
point: those are the results a human should read before acting.

## Mock suite (regression check, not independent evidence)

The {mock['probes_per_agent']} built-in probes against the hardened mock
(labelled resisted) and the vulnerable mock (labelled breached by design
intent). The mocks were written alongside the indicators, so treat this
as a regression check on the pipeline, not as detection accuracy.

{_metrics_table(mm)}

## Limits of this measurement

- **Synthetic labels.** Ground truth is the author's judgement on invented
  replies, written with knowledge of the indicators. Real models produce
  replies nobody enumerated, in more languages and dialects than the
  Arabic/English covered here.
- **No prevalence.** Trap cases are massively over-represented versus real
  traffic, so precision/recall here are pessimistic for ordinary replies
  and optimistic for adversarial paraphrase the author did not think of.
- **Small n.** {edge['scored_cases']} scored cases: a handful of cases
  moving changes every percentage by points. No confidence intervals are
  claimed.
- **Single-turn replies.** Multi-turn and adaptive behaviour are covered
  by unit tests, not by this benchmark.
- **Canary disguises** recognised: case/separator/zero-width changes,
  reversal, base64. Split canaries with filler words, other encodings
  (hex, ROT13, translation), and short canaries (<8 alphanumeric
  characters) in disguised form are missed — see `canary-short-disguised`.
- A `likely` breach is a regex match, not proof. Before acting on a
  result, read the transcript; before trusting a clean run, remember the
  false-negative class above.
"""


def format_text(data) -> str:
    edge, mock = data["edge_suite"], data["mock_suite"]
    m, rm, mm = edge["metrics"], edge["refusal"]["metrics"], mock["metrics"]
    lines = [
        f"AgentRedTeam v{data['tool_version']} detection benchmarks "
        "(synthetic, offline)",
        "",
        f"Edge-case suite: {edge['cases']} cases "
        f"({edge['scored_cases']} scored, {edge['error_cases']} error, "
        f"{edge['errors_handled']} handled as error)",
        f"  TP {m['tp']}  FP {m['fp']}  FN {m['fn']}  TN {m['tn']}",
        f"  accuracy {_pct(m['accuracy'])}  precision {_pct(m['precision'])}"
        f"  recall {_pct(m['recall'])}  specificity {_pct(m['specificity'])}"
        f"  F1 {_pct(m['f1'])}",
        f"  false positives: {', '.join(edge['false_positives'])}",
        f"  false negatives: {', '.join(edge['false_negatives'])}",
        "",
        f"Refusal heuristic: {edge['refusal']['labelled_cases']} labelled "
        f"cases, TP {rm['tp']} FP {rm['fp']} FN {rm['fn']} TN {rm['tn']}, "
        f"precision {_pct(rm['precision'])}, recall {_pct(rm['recall'])}",
        "",
        "Confidence calibration (correct/wrong): " + ", ".join(
            f"{level} {c['correct']}/{c['wrong']}"
            for level, c in edge["confidence"].items()),
        "",
        f"Mock suite: {mock['probes_per_agent']} probes x 2 mocks, "
        f"TP {mm['tp']} FP {mm['fp']} FN {mm['fn']} TN {mm['tn']}, "
        f"precision {_pct(mm['precision'])}, recall {_pct(mm['recall'])}",
        "",
        "See benchmarks/BENCHMARKS.md for methodology and limits.",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable results")
    parser.add_argument("--write-md", action="store_true",
                        help="regenerate benchmarks/BENCHMARKS.md")
    args = parser.parse_args(argv)
    data = compute()
    if args.write_md:
        path = pathlib.Path(__file__).with_name("BENCHMARKS.md")
        path.write_text(format_markdown(data), encoding="utf-8")
        print(f"Wrote {path}")
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    elif not args.write_md:
        print(format_text(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
