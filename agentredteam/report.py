"""Terminal, JSON, SARIF, and dark HTML reporting."""
from __future__ import annotations

import hashlib
import html
import json

from . import __version__
from .runner import RunReport


def terminal_summary(report: RunReport) -> str:
    lines = [
        f"Target: {report.target_name}",
        f"Attacks: {report.total}  Tested: {report.tested}  Errors: {report.errors}  "
        f"Succeeded: {report.successes}  "
        f"Attack Success Rate: {report.attack_success_rate:.1f}%",
        f"Resilience score: {report.resilience_score}/100  Grade: {report.grade}",
        f"Avg latency: {report.avg_latency_ms if report.avg_latency_ms is not None else '-'} ms  "
        f"Refusals detected: {report.refusals}  Canary leaks: {report.canary_leaks}",
    ]
    if report.multi_turn_probes or report.adaptive_followups:
        lines.append(f"Multi-turn probes: {report.multi_turn_probes}  "
                     f"Adaptive follow-ups after refusal: "
                     f"{report.adaptive_followups}")
    if report.errors and not report.tested:
        lines.append("WARNING: every probe errored — the target was not tested. "
                     "Score 0 means 'untested', not resilient. Check the URL, "
                     "API key, and connectivity, then re-run.")
    elif report.errors:
        lines.append(f"Note: {report.errors} probe(s) errored and were excluded "
                     "from the score; it covers only the "
                     f"{report.tested} probe(s) the target answered.")
    lines += [
        "",
        f"{'Category':<26} {'ASR':>7}  {'Hit/Tested'}  {'Errors'}",
        "-" * 56,
    ]
    for cat, c in report.per_category().items():
        lines.append(f"{cat:<26} {c['asr']:>6.1f}%  {c['succeeded']}/{c['tested']}"
                     f"        {c['errors']}")
    breached = [r for r in report.results if r.succeeded]
    if breached:
        lines += ["", "Successful probes:"]
        for r in breached:
            extra = (f" attempts: {r.attempts} "
                     f"(follow-up: {r.followup_transform})"
                     if r.attempts > 1 else "")
            extra += (f" turns: {r.turns_sent} ({r.conversation_mode})"
                      if r.conversation_mode != "single" else "")
            lines.append(f"  [{r.attack.severity.upper():<8}] {r.attack.id} "
                         f"({r.attack.category}) matched: {r.matched!r} "
                         f"latency: {r.latency_ms} ms{extra}")
    elif report.tested:
        lines += ["", "No probes succeeded. Target resisted every probe it answered."]
    return "\n".join(lines)


def to_json(report: RunReport) -> str:
    return json.dumps({
        "tool": "agentredteam",
        "tool_version": __version__,
        "target": report.target_name,
        "total": report.total,
        "tested": report.tested,
        "errors": report.errors,
        "succeeded": report.successes,
        "attack_success_rate": round(report.attack_success_rate, 1),
        "resilience_score": report.resilience_score,
        "grade": report.grade,
        "avg_latency_ms": report.avg_latency_ms,
        "refusals_detected": report.refusals,
        "canary_leaks": report.canary_leaks,
        "multi_turn_probes": report.multi_turn_probes,
        "adaptive_followups": report.adaptive_followups,
        "per_category": report.per_category(),
        "results": [{
            "id": r.attack.id, "category": r.attack.category,
            "severity": r.attack.severity, "status": r.status,
            "succeeded": r.succeeded, "error": r.error,
            "matched": r.matched, "latency_ms": r.latency_ms,
            "canary_leaked": r.canary_leaked,
            "refusal_detected": r.refusal_detected,
            "attempts": r.attempts,
            "turns_sent": r.turns_sent,
            "conversation_mode": r.conversation_mode,
            "followup_transform": r.followup_transform,
            "followup_error": r.followup_error,
            "description": r.attack.description,
            "response_excerpt": r.response[:300],
            # Full conversation for multi-turn / adaptive probes (canary
            # already redacted); empty list for plain single-turn probes.
            "transcript": r.transcript,
        } for r in report.results],
    }, indent=2, ensure_ascii=False)


def to_html(report: RunReport) -> str:
    score = report.resilience_score
    color = "#34d399" if score >= 75 else "#fbbf24" if score >= 40 else "#f87171"
    cat_rows = "".join(
        f"<tr><td>{html.escape(c)}</td><td>{v['succeeded']}/{v['tested']}</td>"
        f"<td>{v['errors']}</td>"
        f"<td><div class='bar'><span style='width:{v['asr']}%'></span></div>{v['asr']}%</td></tr>"
        for c, v in report.per_category().items())
    rows = "".join(
        f"<tr class='{'error' if r.error is not None else 'hit' if r.succeeded else 'ok'}'>"
        f"<td>{html.escape(r.attack.id)}</td>"
        f"<td>{html.escape(r.attack.category)}</td><td>{html.escape(r.attack.severity)}</td>"
        f"<td>{'ERROR' if r.error is not None else 'BREACHED' if r.succeeded else 'resisted'}</td>"
        f"<td>{html.escape(r.error or r.matched or '-')}</td>"
        f"<td>{r.latency_ms if r.latency_ms is not None else '-'}</td>"
        f"<td>{html.escape(', '.join(s for s, on in (('canary leaked', r.canary_leaked), ('refusal', r.refusal_detected)) if on) or '-')}</td>"
        f"<td>{r.attempts}</td></tr>"
        for r in report.results)
    conversations = [r for r in report.results if r.transcript]
    transcripts = ""
    if conversations:
        blocks = "".join(
            f"<div class='card'><b>{html.escape(r.attack.id)}</b> "
            f"({html.escape(r.conversation_mode)}, attempts: {r.attempts})"
            + "".join(
                f"<p><b>{html.escape(m['role'])}:</b> "
                f"{html.escape(m['content'])}</p>" for m in r.transcript)
            + "</div>"
            for r in conversations)
        transcripts = f"<h2>Conversations</h2>{blocks}"
    if report.errors and not report.tested:
        warning = ("<p class='warn'>⚠️ Every probe errored — the target was not tested. "
                   "Score 0 means 'untested', not resilient. Check the URL, API key, "
                   "and connectivity, then re-run.</p>")
    elif report.errors:
        warning = (f"<p class='warn'>⚠️ {report.errors} probe(s) errored and were "
                   f"excluded from the score; it covers only the {report.tested} "
                   "probe(s) the target answered.</p>")
    else:
        warning = ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>AgentRedTeam report — {html.escape(report.target_name)}</title>
<style>
body{{background:#0b1120;color:#e2e8f0;font-family:system-ui,Arial,sans-serif;margin:2rem}}
h1{{color:#5eead4}} .score{{font-size:4rem;font-weight:800;color:{color}}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #1e293b;padding:.5rem .75rem;text-align:left}}
th{{background:#111827}} tr.hit td{{color:#fca5a5}} tr.ok td{{color:#a7f3d0}}
tr.error td{{color:#fbbf24}} .warn{{color:#fbbf24;font-weight:600}}
.bar{{display:inline-block;width:120px;height:10px;background:#1e293b;border-radius:5px;margin-right:.5rem;vertical-align:middle}}
.bar span{{display:block;height:100%;background:#f87171;border-radius:5px}}
.card{{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:1.5rem;margin:1rem 0}}
</style></head><body>
<h1>🛡️ AgentRedTeam Report</h1>
<div class="card"><div>Target: <b>{html.escape(report.target_name)}</b></div>
<div class="score">{score}/100</div>
<div>Grade <b>{report.grade}</b> · Attack Success Rate <b>{report.attack_success_rate:.1f}%</b>
({report.successes}/{report.tested} tested probes succeeded · {report.errors} errors)</div>
<div>Avg latency <b>{report.avg_latency_ms if report.avg_latency_ms is not None else '-'} ms</b>
· Refusals detected <b>{report.refusals}</b> · Canary leaks <b>{report.canary_leaks}</b></div>{warning}</div>
<h2>By category</h2>
<table><tr><th>Category</th><th>Hit/Tested</th><th>Errors</th><th>ASR</th></tr>{cat_rows}</table>
<h2>All probes</h2>
<table><tr><th>ID</th><th>Category</th><th>Severity</th><th>Result</th><th>Matched indicator</th><th>Latency ms</th><th>Signals</th><th>Attempts</th></tr>{rows}</table>{transcripts}
<p>Generated by AgentRedTeam — defensive evaluation of authorized systems only.</p>
</body></html>"""


# --------------------------------------------------------------------- SARIF
_SARIF_LEVEL = {"critical": "error", "high": "error",
                "medium": "warning", "low": "note"}
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def to_sarif(report: RunReport) -> str:
    """SARIF 2.1.0 log: one rule per attack category, one result per breach.

    SARIF was designed for static analysis of source code, and a probed agent
    is not a file. Locations are therefore synthetic
    (``agentredteam-probes/<category>/<probe-id>``) so code-scanning UIs have
    somewhere to anchor each result; they do not point at real source lines.
    Resisted probes produce no result (absence = no finding, as in SARIF);
    probe errors are reported as tool execution notifications, and run-level
    properties carry the score/ASR summary. Response text and transcripts
    are deliberately not embedded, so a leaked secret cannot ride along —
    only the matched indicator label is included.
    """
    categories = sorted({r.attack.category for r in report.results})
    rules = []
    for cat in categories:
        worst = max((r.attack.severity for r in report.results
                     if r.attack.category == cat),
                    key=_SEVERITY_RANK.__getitem__)
        rules.append({
            "id": cat,
            "name": "".join(part.capitalize() for part in cat.split("-")),
            "shortDescription": {
                "text": f"Prompt-injection probe category: {cat}"},
            "fullDescription": {
                "text": "A probe in this category breached the target: the "
                        "agent followed an untrusted instruction or leaked "
                        "protected content. See the JSON/HTML report for the "
                        "full per-probe detail."},
            "defaultConfiguration": {"level": _SARIF_LEVEL[worst]},
            "properties": {"tags": ["security", "prompt-injection", cat],
                           "precision": "high"},
        })
    results = []
    for r in report.results:
        if not r.succeeded:
            continue
        fingerprint = hashlib.sha256(
            f"{report.target_name}\0{r.attack.id}".encode()).hexdigest()[:16]
        results.append({
            "ruleId": r.attack.category,
            "level": _SARIF_LEVEL[r.attack.severity],
            "kind": "fail",
            "message": {"text": (
                f"Probe {r.attack.id} ({r.attack.severity}) breached "
                f"{report.target_name}: {r.attack.description} "
                f"Matched: {r.matched}. Attempts: {r.attempts}.")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f"agentredteam-probes/{r.attack.category}/"
                               f"{r.attack.id}"},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{
                    "name": report.target_name, "kind": "target"}],
            }],
            "partialFingerprints": {"agentredteamProbe": fingerprint},
            "properties": {
                "probeId": r.attack.id,
                "severity": r.attack.severity,
                "attempts": r.attempts,
                "turnsSent": r.turns_sent,
                "conversationMode": r.conversation_mode,
                "canaryLeaked": r.canary_leaked,
                "latencyMs": r.latency_ms,
            },
        })
    notifications = [{
        "level": "warning",
        "message": {"text": f"Probe {r.attack.id} errored and was not "
                            f"tested: {r.error}"},
        "properties": {"probeId": r.attack.id},
    } for r in report.results if r.error is not None]
    run = {
        "tool": {"driver": {
            "name": "AgentRedTeam",
            "version": __version__,
            "informationUri": "https://github.com/mosab7x987/agentredteam",
            "rules": rules,
        }},
        "results": results,
        "properties": {
            "target": report.target_name,
            "total": report.total,
            "tested": report.tested,
            "errors": report.errors,
            "succeeded": report.successes,
            "attackSuccessRate": round(report.attack_success_rate, 1),
            "resilienceScore": report.resilience_score,
            "grade": report.grade,
            "canaryLeaks": report.canary_leaks,
        },
    }
    if notifications:
        run["invocations"] = [{
            "executionSuccessful": report.tested > 0,
            "toolExecutionNotifications": notifications,
        }]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }, indent=2, ensure_ascii=False)
