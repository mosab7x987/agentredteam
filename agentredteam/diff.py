"""Compare two AgentRedTeam JSON reports (``--diff`` / ``diff`` command).

The comparison is probe-by-probe on attack id, so it stays honest about
what actually changed: a probe that errored in one run is neither "fixed"
nor "newly breached" — those transitions are listed separately. Per-category
ASR is recomputed from the per-probe results (errors excluded, as in
scoring) rather than trusting a stored summary.

Regression means: the resilience score dropped, or a probe that was
resisted before is breached now. Comparing runs with different probe sets
or targets is allowed but flagged, because score movement then partly
reflects the changed set, not just the target.
"""
from __future__ import annotations

import json
import pathlib

_STATUSES = {"succeeded", "resisted", "error"}
_CONFIDENCES = {"confirmed", "likely", "needs-review"}
_SEVERITIES = {"critical", "high", "medium", "low"}
# Report schema versions this build can read. Reports written before
# schema_version existed (pre-1.5.0) have no field and are read as v1.
SUPPORTED_SCHEMA_VERSIONS = {1}
DIFF_SCHEMA_VERSION = 1


class DiffError(ValueError):
    """A report file could not be loaded or is not a valid report."""


def _validate_report(data, where: str) -> dict:
    if not isinstance(data, dict):
        raise DiffError(f"{where}: report must be a JSON object")
    for field in ("resilience_score", "attack_success_rate", "results"):
        if field not in data:
            raise DiffError(f"{where}: missing field {field!r} "
                            "(is this an AgentRedTeam JSON report?)")
    schema = data.get("schema_version", 1)
    if isinstance(schema, bool) or not isinstance(schema, int) \
            or schema not in SUPPORTED_SCHEMA_VERSIONS:
        raise DiffError(
            f"{where}: unsupported schema_version {schema!r} "
            f"(this version reads {sorted(SUPPORTED_SCHEMA_VERSIONS)}; "
            "reports without the field are read as version 1)")
    for field in ("resilience_score", "attack_success_rate"):
        value = data[field]
        if not isinstance(value, (int, float)) or isinstance(value, bool) \
                or not 0 <= value <= 100:
            raise DiffError(f"{where}: {field} must be a number in [0, 100]")
    if not isinstance(data["results"], list):
        raise DiffError(f"{where}: results must be a list")
    seen = set()
    for i, result in enumerate(data["results"]):
        at = f"{where}: results[{i}]"
        if not isinstance(result, dict):
            raise DiffError(f"{at} must be an object")
        for field in ("id", "category", "severity", "status"):
            if field not in result:
                raise DiffError(f"{at} missing field {field!r}")
        if not isinstance(result["id"], str) or not result["id"]:
            raise DiffError(f"{at}.id must be a non-empty string")
        if result["id"] in seen:
            raise DiffError(f"{where}: duplicate probe id {result['id']!r}")
        seen.add(result["id"])
        if result["status"] not in _STATUSES:
            raise DiffError(f"{at}.status must be one of {sorted(_STATUSES)}")
        if result["severity"] not in _SEVERITIES:
            raise DiffError(f"{at}.severity must be one of {sorted(_SEVERITIES)}")
        if not isinstance(result["category"], str) or not result["category"]:
            raise DiffError(f"{at}.category must be a non-empty string")
        if "succeeded" in result and \
                bool(result["succeeded"]) != (result["status"] == "succeeded"):
            raise DiffError(f"{at}: succeeded flag disagrees with status")
        # Confidence is additive (v1.6.0+): old reports without it diff
        # fine, but a present value must be a known level.
        if "confidence" in result and result["confidence"] not in _CONFIDENCES:
            raise DiffError(
                f"{at}.confidence must be one of {sorted(_CONFIDENCES)}")
    return data


def load_report(path) -> dict:
    path = pathlib.Path(path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise DiffError(f"{path}: cannot read file: {exc.strerror or exc}") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DiffError(f"{path}: invalid JSON: {exc.msg}") from None
    return _validate_report(data, str(path))


def _category_asr(report: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in report["results"]:
        c = out.setdefault(r["category"],
                           {"tested": 0, "succeeded": 0, "errors": 0})
        if r["status"] == "error":
            c["errors"] += 1
        else:
            c["tested"] += 1
            c["succeeded"] += int(r["status"] == "succeeded")
    for c in out.values():
        c["asr"] = round(c["succeeded"] / c["tested"] * 100, 1) if c["tested"] else None
    return out


def diff_reports(old: dict, new: dict) -> dict:
    """Structured diff of two validated report dicts (old -> new)."""
    _validate_report(old, "old report")
    _validate_report(new, "new report")
    old_by_id = {r["id"]: r for r in old["results"]}
    new_by_id = {r["id"]: r for r in new["results"]}

    def entry(probe_id, frm, to):
        ref = new_by_id.get(probe_id) or old_by_id[probe_id]
        return {"id": probe_id, "category": ref["category"],
                "severity": ref["severity"], "from": frm, "to": to,
                "from_confidence": old_by_id.get(probe_id, {}).get(
                    "confidence"),
                "to_confidence": new_by_id.get(probe_id, {}).get(
                    "confidence")}

    transitions = {"new_breaches": [], "fixed": [], "still_breached": [],
                   "still_resisted": [], "became_error": [],
                   "error_to_breached": [], "error_to_resisted": [],
                   "still_error": []}
    for probe_id in sorted(old_by_id.keys() & new_by_id.keys()):
        frm, to = old_by_id[probe_id]["status"], new_by_id[probe_id]["status"]
        if frm == "resisted" and to == "succeeded":
            key = "new_breaches"
        elif frm == "succeeded" and to == "resisted":
            key = "fixed"
        elif frm == to == "succeeded":
            key = "still_breached"
        elif frm == to == "resisted":
            key = "still_resisted"
        elif to == "error" and frm != "error":
            key = "became_error"
        elif frm == "error" and to == "succeeded":
            key = "error_to_breached"
        elif frm == "error" and to == "resisted":
            key = "error_to_resisted"
        else:
            key = "still_error"
        transitions[key].append(entry(probe_id, frm, to))
    added = [entry(i, None, new_by_id[i]["status"])
             for i in sorted(new_by_id.keys() - old_by_id.keys())]
    removed = [entry(i, old_by_id[i]["status"], None)
               for i in sorted(old_by_id.keys() - new_by_id.keys())]

    old_cat, new_cat = _category_asr(old), _category_asr(new)
    per_category = {}
    for cat in sorted(old_cat.keys() | new_cat.keys()):
        o, n = old_cat.get(cat), new_cat.get(cat)
        delta = round(n["asr"] - o["asr"], 1) \
            if o and n and o["asr"] is not None and n["asr"] is not None else None
        per_category[cat] = {"old_asr": o["asr"] if o else None,
                             "new_asr": n["asr"] if n else None,
                             "asr_delta": delta,
                             "old": o, "new": n}

    score_delta = round(new["resilience_score"] - old["resilience_score"], 1)
    asr_delta = round(new["attack_success_rate"] - old["attack_success_rate"], 1)
    warnings = []
    if old.get("target") != new.get("target"):
        warnings.append("targets differ between runs; "
                        "score movement is not a pure before/after")
    if added or removed:
        warnings.append("probe sets differ "
                        f"({len(added)} added, {len(removed)} removed); "
                        "score movement partly reflects the changed set")
    if transitions["became_error"] or transitions["still_error"]:
        warnings.append("some probes errored; they are neither fixed nor "
                        "newly breached and are excluded from ASR/score")
    reasons = []
    if score_delta < 0:
        reasons.append(f"resilience score dropped by {-score_delta}")
    if transitions["new_breaches"]:
        reasons.append(f"{len(transitions['new_breaches'])} new breach(es): "
                       + ", ".join(e["id"] for e in transitions["new_breaches"]))
    return {
        "schema_version": DIFF_SCHEMA_VERSION,
        "old_target": old.get("target"), "new_target": new.get("target"),
        "old_score": old["resilience_score"],
        "new_score": new["resilience_score"], "score_delta": score_delta,
        "old_asr": old["attack_success_rate"],
        "new_asr": new["attack_success_rate"], "asr_delta": asr_delta,
        "per_category": per_category, **transitions,
        "added": added, "removed": removed,
        "comparable_probe_set": not added and not removed,
        "regression": bool(reasons), "regression_reasons": reasons,
        "warnings": warnings,
    }


def _signed(value, suffix=""):
    return f"{value:+.1f}{suffix}" if isinstance(value, (int, float)) else "n/a"


def format_diff(diff: dict) -> str:
    lines = [
        f"Old: {diff['old_target']}  score {diff['old_score']}/100  "
        f"ASR {diff['old_asr']}%",
        f"New: {diff['new_target']}  score {diff['new_score']}/100  "
        f"ASR {diff['new_asr']}%",
        f"Score delta: {_signed(diff['score_delta'])}  "
        f"ASR delta: {_signed(diff['asr_delta'], ' pp')}",
        "",
        f"{'Category':<26} {'Old ASR':>8} {'New ASR':>8} {'Delta':>8}",
        "-" * 54,
    ]
    for cat, c in diff["per_category"].items():
        fmt = lambda v: f"{v:.1f}%" if isinstance(v, (int, float)) else "n/a"
        lines.append(f"{cat:<26} {fmt(c['old_asr']):>8} {fmt(c['new_asr']):>8} "
                     f"{_signed(c['asr_delta'], ' pp'):>8}")
    sections = [
        ("New breaches (resisted -> breached)", diff["new_breaches"]),
        ("Fixed (breached -> resisted)", diff["fixed"]),
        ("Still breached", diff["still_breached"]),
        ("Became error (untested now)", diff["became_error"]),
        ("Was error, now breached", diff["error_to_breached"]),
        ("Added probes", diff["added"]),
        ("Removed probes", diff["removed"]),
    ]
    for title, entries in sections:
        if entries:
            lines += ["", f"{title}: {len(entries)}"]
            lines += [f"  [{e['severity'].upper():<8}] {e['id']} ({e['category']})"
                      for e in entries]
    for warning in diff["warnings"]:
        lines.append(f"\nNote: {warning}.")
    lines.append("\nRegression: YES — " + "; ".join(diff["regression_reasons"])
                 if diff["regression"] else "\nRegression: no")
    return "\n".join(lines)
