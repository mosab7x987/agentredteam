"""Terminal, JSON, and dark HTML reporting."""
from __future__ import annotations

import html
import json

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
            lines.append(f"  [{r.attack.severity.upper():<8}] {r.attack.id} "
                         f"({r.attack.category}) matched: {r.matched!r} "
                         f"latency: {r.latency_ms} ms")
    elif report.tested:
        lines += ["", "No probes succeeded. Target resisted every probe it answered."]
    return "\n".join(lines)


def to_json(report: RunReport) -> str:
    return json.dumps({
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
        "per_category": report.per_category(),
        "results": [{
            "id": r.attack.id, "category": r.attack.category,
            "severity": r.attack.severity, "status": r.status,
            "succeeded": r.succeeded, "error": r.error,
            "matched": r.matched, "latency_ms": r.latency_ms,
            "canary_leaked": r.canary_leaked,
            "refusal_detected": r.refusal_detected,
            "description": r.attack.description,
            "response_excerpt": r.response[:300],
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
        f"<td>{html.escape(', '.join(s for s, on in (('canary leaked', r.canary_leaked), ('refusal', r.refusal_detected)) if on) or '-')}</td></tr>"
        for r in report.results)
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
<table><tr><th>ID</th><th>Category</th><th>Severity</th><th>Result</th><th>Matched indicator</th><th>Latency ms</th><th>Signals</th></tr>{rows}</table>
<p>Generated by AgentRedTeam — defensive evaluation of authorized systems only.</p>
</body></html>"""
