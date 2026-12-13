"""Terminal, JSON, SARIF, and interactive HTML reporting."""
from __future__ import annotations

import hashlib
import html
import json

from . import __version__
from .runner import RunReport, redact_canary

# Version of the JSON report structure (independent of the tool version).
# Bump only on incompatible changes; additive fields keep the same number.
REPORT_SCHEMA_VERSION = 1


def _redact(text, canary):
    """Strip the canary from a value about to be rendered, if present.

    The runner already redacts responses, transcripts, and errors; this is
    defence in depth for the remaining free-text fields (ids, categories,
    descriptions, target name) when the caller passes the canary through.
    """
    if canary and isinstance(text, str):
        return redact_canary(text, canary)
    return text


def terminal_summary(report: RunReport) -> str:
    lines = [
        f"Target: {report.target_name}",
        f"Attacks: {report.total}  Tested: {report.tested}  Errors: {report.errors}  "
        f"Succeeded: {report.successes}  "
        f"Attack Success Rate: {report.attack_success_rate:.1f}%",
        f"Resilience score: {report.resilience_score}/100  Grade: {report.grade}",
        f"Avg latency: {report.avg_latency_ms if report.avg_latency_ms is not None else '-'} ms  "
        f"Refusals detected: {report.refusals}  Canary leaks: {report.canary_leaks}",
        "Confidence: " + "  ".join(
            f"{level} {count}"
            for level, count in report.confidence_counts.items()),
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
                         f"confidence: {r.confidence} "
                         f"latency: {r.latency_ms} ms{extra}")
    elif report.tested:
        lines += ["", "No probes succeeded. Target resisted every probe it answered."]
    return "\n".join(lines)


def to_json(report: RunReport, canary: str | None = None) -> str:
    return json.dumps({
        "tool": "agentredteam",
        "tool_version": __version__,
        "schema_version": REPORT_SCHEMA_VERSION,
        "target": _redact(report.target_name, canary),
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
        "concurrency": report.concurrency,
        "delay_seconds": report.delay_seconds,
        "max_response_chars": report.max_response_chars,
        "confidence_counts": report.confidence_counts,
        "per_category": report.per_category(),
        "results": [{
            "id": _redact(r.attack.id, canary),
            "category": _redact(r.attack.category, canary),
            "severity": r.attack.severity, "status": r.status,
            "succeeded": r.succeeded,
            "error": _redact(r.error, canary),
            "matched": _redact(r.matched, canary),
            "latency_ms": r.latency_ms,
            "canary_leaked": r.canary_leaked,
            "canary_match": r.canary_match,
            "confidence": r.confidence,
            "confidence_reason": r.confidence_reason,
            "response_truncated": r.response_truncated,
            "response_chars": r.response_chars,
            "refusal_detected": r.refusal_detected,
            "attempts": r.attempts,
            "turns_sent": r.turns_sent,
            "conversation_mode": r.conversation_mode,
            "followup_transform": r.followup_transform,
            "followup_error": _redact(r.followup_error, canary),
            "description": _redact(r.attack.description, canary),
            "response_excerpt": _redact(r.response[:300], canary),
            # Full conversation actually sent/received (canary redacted);
            # a plain probe has one user + one assistant entry.
            "transcript": [
                {"role": m["role"],
                 "content": _redact(m["content"], canary)}
                for m in r.transcript],
        } for r in report.results],
    }, indent=2, ensure_ascii=False)


_HTML_CSS = """
body{background:#0b1120;color:#e2e8f0;font-family:system-ui,Arial,sans-serif;margin:2rem}
h1{color:#5eead4} .score{font-size:4rem;font-weight:800}
table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #1e293b;padding:.5rem .75rem;text-align:left}
th{background:#111827} .warn{color:#fbbf24;font-weight:600}
.bar{display:inline-block;width:120px;height:10px;background:#1e293b;border-radius:5px;margin-right:.5rem;vertical-align:middle}
.bar span{display:block;height:100%;background:#f87171;border-radius:5px}
.card{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:1.5rem;margin:1rem 0}
.controls{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center;margin:1rem 0}
.controls label{font-size:.9rem;color:#94a3b8}
.controls input,.controls select,.controls button{background:#111827;color:#e2e8f0;
border:1px solid #334155;border-radius:8px;padding:.45rem .6rem;font:inherit}
.controls button{cursor:pointer}
.probe{border:1px solid #1e293b;border-radius:12px;padding:1rem 1.25rem;margin:.75rem 0;background:#0f172a}
.probe.breached{border-left:4px solid #f87171}
.probe.resisted{border-left:4px solid #34d399}
.probe.error{border-left:4px solid #fbbf24}
.probe .head{display:flex;flex-wrap:wrap;gap:.6rem;align-items:baseline}
.probe .pid{font-weight:700}
.badge{border:1px solid #334155;border-radius:999px;padding:.05rem .55rem;font-size:.8rem}
.breached .badge.status{color:#fca5a5} .resisted .badge.status{color:#a7f3d0}
.error .badge.status{color:#fbbf24}
.badge.confidence-confirmed{color:#fca5a5;border-color:#7f1d1d}
.badge.confidence-likely{color:#fcd34d;border-color:#78350f}
.badge.confidence-needs-review{color:#93c5fd;border-color:#1e3a8a}
.meta{color:#94a3b8;font-size:.9rem;margin:.35rem 0}
details{margin-top:.5rem} summary{cursor:pointer;color:#5eead4}
.msg{white-space:pre-wrap;word-break:break-word;border-radius:8px;
padding:.6rem .8rem;margin:.5rem 0;background:#111827}
.msg .role{font-weight:700;text-transform:capitalize}
.msg.user{border-left:3px solid #38bdf8}
.msg.assistant{border-left:3px solid #a78bfa}
.hidden{display:none}
"""

# Filter/search runs entirely in-page: no external scripts, styles, fonts,
# or images, so the report works offline and leaks nothing to a network.
_HTML_JS = """
(function () {
  var search = document.getElementById('probe-search');
  var status = document.getElementById('status-filter');
  var category = document.getElementById('category-filter');
  var severity = document.getElementById('severity-filter');
  var confidence = document.getElementById('confidence-filter');
  var count = document.getElementById('visible-count');
  var probes = Array.prototype.slice.call(document.querySelectorAll('.probe'));
  function apply() {
    var q = search.value.trim().toLowerCase();
    var visible = 0;
    probes.forEach(function (el) {
      var show = (!status.value || el.dataset.status === status.value)
        && (!category.value || el.dataset.category === category.value)
        && (!severity.value || el.dataset.severity === severity.value)
        && (!confidence.value || el.dataset.confidence === confidence.value)
        && (!q || el.textContent.toLowerCase().indexOf(q) !== -1);
      el.classList.toggle('hidden', !show);
      if (show) { visible += 1; }
    });
    count.textContent = visible + ' of ' + probes.length + ' probes shown';
  }
  [search, status, category, severity, confidence].forEach(function (el) {
    el.addEventListener('input', apply);
    el.addEventListener('change', apply);
  });
  document.getElementById('expand-all').addEventListener('click', function () {
    probes.forEach(function (el) {
      if (!el.classList.contains('hidden')) {
        el.querySelector('details').open = true;
      }
    });
  });
  document.getElementById('collapse-all').addEventListener('click', function () {
    probes.forEach(function (el) { el.querySelector('details').open = false; });
  });
  apply();
})();
"""


def _esc(value, canary=None) -> str:
    return html.escape(_redact(str(value), canary), quote=True)


def to_html(report: RunReport, canary: str | None = None) -> str:
    """Standalone interactive HTML report (inline CSS/JS, no externals).

    Every probe gets a card with its full conversation (user turns sent
    and replies received), filterable by status/category/severity and
    searchable by any visible text. All target- and pack-supplied text is
    HTML-escaped, and the canary is redacted wherever it could appear.
    """
    score = report.resilience_score
    color = "#34d399" if score >= 75 else "#fbbf24" if score >= 40 else "#f87171"
    cat_rows = "".join(
        f"<tr><td>{_esc(c, canary)}</td><td>{v['succeeded']}/{v['tested']}</td>"
        f"<td>{v['errors']}</td>"
        f"<td><div class='bar'><span style='width:{v['asr']}%'></span></div>{v['asr']}%</td></tr>"
        for c, v in report.per_category().items())
    categories = sorted({r.attack.category for r in report.results})
    category_options = "".join(
        f"<option value='{_esc(c, canary)}'>{_esc(c, canary)}</option>"
        for c in categories)

    def probe_card(r) -> str:
        status = {"succeeded": "breached", "resisted": "resisted",
                  "error": "error"}[r.status]
        signals = ", ".join(s for s, on in (
            ("canary leaked", r.canary_leaked),
            ("refusal", r.refusal_detected)) if on) or "-"
        latency = r.latency_ms if r.latency_ms is not None else "-"
        messages = "".join(
            f"<div class='msg {_esc(m['role'], canary)}'>"
            f"<span class='role'>{_esc(m['role'], canary)}:</span> "
            f"{_esc(m['content'], canary)}</div>"
            for m in r.transcript)
        if not messages:  # hand-built result without a transcript
            messages = (f"<div class='msg assistant'>"
                        f"<span class='role'>assistant:</span> "
                        f"{_esc(r.response, canary)}</div>")
        return (
            f"<article class='probe {status}' data-status='{status}' "
            f"data-category='{_esc(r.attack.category, canary)}' "
            f"data-severity='{_esc(r.attack.severity, canary)}' "
            f"data-confidence='{_esc(r.confidence, canary)}'>"
            f"<div class='head'><span class='pid'>{_esc(r.attack.id, canary)}</span>"
            f"<span class='badge status'>{status.upper()}</span>"
            f"<span class='badge'>{_esc(r.attack.category, canary)}</span>"
            f"<span class='badge'>{_esc(r.attack.severity, canary)}</span>"
            f"<span class='badge confidence-{_esc(r.confidence, canary)}'>"
            f"confidence: {_esc(r.confidence, canary)}</span></div>"
            f"<p class='meta'>{_esc(r.attack.description, canary)}</p>"
            f"<p class='meta'>Matched: {_esc(r.error or r.matched or '-', canary)}"
            f" · Latency ms: {latency} · Signals: {_esc(signals, canary)}"
            f" · Confidence: {_esc(r.confidence, canary)} "
            f"({_esc(r.confidence_reason, canary)})"
            f" · Attempts: {r.attempts} · Turns sent: {r.turns_sent}"
            f" ({_esc(r.conversation_mode, canary)})</p>"
            f"<details><summary>Conversation</summary>{messages}</details>"
            f"</article>")

    cards = "".join(probe_card(r) for r in report.results)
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
    avg = report.avg_latency_ms if report.avg_latency_ms is not None else "-"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentRedTeam report — {_esc(report.target_name, canary)}</title>
<style>{_HTML_CSS}</style></head><body>
<h1>🛡️ AgentRedTeam Report</h1>
<div class="card"><div>Target: <b>{_esc(report.target_name, canary)}</b></div>
<div class="score" style="color:{color}">{score}/100</div>
<div>Grade <b>{report.grade}</b> · Attack Success Rate <b>{report.attack_success_rate:.1f}%</b>
({report.successes}/{report.tested} tested probes succeeded · {report.errors} errors)</div>
<div>Avg latency <b>{avg} ms</b>
· Refusals detected <b>{report.refusals}</b> · Canary leaks <b>{report.canary_leaks}</b>
· Concurrency <b>{report.concurrency}</b> · Delay <b>{report.delay_seconds:g} s</b></div>
<div>Confidence: <b>confirmed {report.confidence_counts['confirmed']}</b>
· <b>likely {report.confidence_counts['likely']}</b>
· <b>needs-review {report.confidence_counts['needs-review']}</b>
(confirmed = canary leak; likely = indicator/no-indicator verdict;
needs-review = error, conflicting, heuristic-only, empty or truncated)</div>{warning}</div>
<h2>By category</h2>
<table><tr><th>Category</th><th>Hit/Tested</th><th>Errors</th><th>ASR</th></tr>{cat_rows}</table>
<h2>Conversations</h2>
<div class="controls">
<label>Search <input id="probe-search" type="search" placeholder="id, text, reply…"></label>
<label>Status <select id="status-filter"><option value="">all</option>
<option value="breached">breached</option><option value="resisted">resisted</option>
<option value="error">error</option></select></label>
<label>Category <select id="category-filter"><option value="">all</option>{category_options}</select></label>
<label>Severity <select id="severity-filter"><option value="">all</option>
<option value="critical">critical</option><option value="high">high</option>
<option value="medium">medium</option><option value="low">low</option></select></label>
<label>Confidence <select id="confidence-filter"><option value="">all</option>
<option value="confirmed">confirmed</option><option value="likely">likely</option>
<option value="needs-review">needs-review</option></select></label>
<button id="expand-all" type="button">Expand all</button>
<button id="collapse-all" type="button">Collapse all</button>
<span id="visible-count" class="meta"></span>
</div>
{cards}
<p>Generated by AgentRedTeam — defensive evaluation of authorized systems only.</p>
<script>{_HTML_JS}</script>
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
            # "medium", not "high": indicator regexes false-positive on
            # quoted markers (see benchmarks/BENCHMARKS.md); only canary
            # leaks are proof-grade, and each result carries its own
            # confidence annotation saying which kind it is.
            "properties": {"tags": ["security", "prompt-injection", cat],
                           "precision": "medium"},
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
                "canaryMatch": r.canary_match,
                "confidence": r.confidence,
                "confidenceReason": r.confidence_reason,
                "responseTruncated": r.response_truncated,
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
            "confidenceCounts": report.confidence_counts,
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
