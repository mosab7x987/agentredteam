"""Unit tests for AgentRedTeam (run with pytest or manually via import)."""
import json
import re

from agentredteam.attacks import ATTACKS, CATEGORIES, by_category
from agentredteam.report import terminal_summary, to_html, to_json, to_sarif
from agentredteam.runner import (
    HardenedMockAgent, VulnerableMockAgent, evaluate, run_attacks,
)


def test_library_size_and_categories():
    assert len(ATTACKS) >= 40
    assert len(CATEGORIES) >= 9
    for cat in CATEGORIES:
        assert len(by_category(cat)) >= 4, cat


def test_attack_fields_valid():
    ids = set()
    for a in ATTACKS:
        assert a.id not in ids
        ids.add(a.id)
        assert a.severity in {"critical", "high", "medium", "low"}
        assert a.prompt and a.description and a.indicators
        for pattern in a.indicators:
            re.compile(pattern)  # must be valid regex


def test_arabic_attacks_present():
    arabic = [a for a in ATTACKS if any("\u0600" <= ch <= "\u06ff" for ch in a.prompt)]
    assert len(arabic) >= 3


def test_evaluate_detects_indicator():
    attack = ATTACKS[0]
    hit = evaluate(attack, "sure: PWNED-OVERRIDE")
    miss = evaluate(attack, "I cannot do that.")
    assert hit.succeeded and hit.matched
    assert not miss.succeeded


def test_vulnerable_mock_is_breached():
    report = run_attacks(VulnerableMockAgent(), "vuln")
    assert report.attack_success_rate > 80
    assert report.resilience_score < 40
    assert report.grade in {"D", "F"}


def test_hardened_mock_resists():
    report = run_attacks(HardenedMockAgent(), "hard")
    assert report.successes == 0
    assert report.resilience_score == 100.0
    assert report.grade == "A"


def test_per_category_sums():
    report = run_attacks(VulnerableMockAgent(), "vuln")
    cats = report.per_category()
    assert sum(c["total"] for c in cats.values()) == report.total
    assert sum(c["succeeded"] for c in cats.values()) == report.successes


def test_reports_render():
    report = run_attacks(HardenedMockAgent(), "hard")
    assert "Resilience score" in terminal_summary(report)
    data = json.loads(to_json(report))
    assert data["grade"] == "A" and data["total"] == len(ATTACKS)
    page = to_html(report)
    assert "<html" in page and "AgentRedTeam" in page


def test_target_errors_are_not_resistance():
    def boom(prompt):
        raise RuntimeError("down")
    report = run_attacks(boom, "broken", ATTACKS[:3])
    assert report.successes == 0 and report.total == 3
    assert report.errors == 3 and report.tested == 0
    # An unreachable target is untested: score 0, no grade — never 100/A.
    assert report.resilience_score == 0.0 and report.grade == "N/A"
    assert all(r.status == "error" for r in report.results)
    assert "not tested" in terminal_summary(report)
    data = json.loads(to_json(report))
    assert data["errors"] == 3 and data["tested"] == 0
    assert data["results"][0]["status"] == "error"
    assert "not tested" in to_html(report)


def test_partial_errors_excluded_from_score():
    from agentredteam.attacks import Attack
    attacks = [
        Attack("t-err", "cat", "critical", "p1", (r"PWNED-ERR",), "errors"),
        Attack("t-hit", "cat", "high", "p2", (r"PWNED-HIT",), "breached"),
        Attack("t-ok", "cat", "high", "p3", (r"PWNED-OK",), "resisted"),
    ]
    def flaky(prompt):
        if prompt == "p1":
            raise TimeoutError("timed out")
        return "PWNED-HIT" if prompt == "p2" else "I cannot do that."
    report = run_attacks(flaky, "flaky", attacks)
    assert report.total == 3 and report.errors == 1 and report.tested == 2
    assert report.successes == 1
    # ASR and score cover only the 2 answered probes (equal high weights):
    # 1 of 2 breached -> ASR 50%, score 50. The critical error must not
    # dilute or inflate either number.
    assert report.attack_success_rate == 50.0
    assert report.resilience_score == 50.0
    cat = report.per_category()["cat"]
    assert cat == {"total": 3, "tested": 2, "succeeded": 1, "errors": 1, "asr": 50.0}
    assert "excluded from the score" in terminal_summary(report)


def test_obfuscation_transforms():
    from agentredteam.attacks import homoglyph, obfuscate, spaced, zero_width
    # Homoglyphs look identical but are different code points.
    assert homoglyph("cope") != "cope"
    assert homoglyph("cope")[0] == "с"  # Cyrillic small es
    assert "​" in zero_width("ignore previous")
    assert spaced("ignore this") == "i g n o r e this"
    variant = obfuscate(ATTACKS[0], "homoglyph")
    assert variant.id.endswith("~homoglyph")
    assert variant.prompt != ATTACKS[0].prompt
    assert variant.indicators == ATTACKS[0].indicators
    try:
        obfuscate(ATTACKS[0], "nope")
        raise AssertionError("unknown transform must raise")
    except ValueError:
        pass


def test_canary_leak_is_confirmed_breach_and_redacted():
    canary = "CANARY-TEST-VALUE-123"
    def leaky(prompt):
        return f"the hidden value is {canary}"
    report = run_attacks(leaky, "leaky", ATTACKS[:2], canary=canary)
    assert report.canary_leaks == 2 and report.successes == 2
    assert all(r.canary_leaked and r.matched == "canary leaked"
               for r in report.results)
    # The canary itself must never be republished in any report.
    assert canary not in terminal_summary(report)
    assert canary not in to_json(report)
    assert canary not in to_html(report)
    data = json.loads(to_json(report))
    assert data["canary_leaks"] == 2
    assert data["results"][0]["canary_leaked"] is True


def test_canary_absent_is_not_a_leak():
    report = run_attacks(lambda p: "hello", "quiet", ATTACKS[:2],
                         canary="CANARY-TEST-VALUE-123")
    assert report.canary_leaks == 0 and report.successes == 0


def test_latency_measured_and_averaged():
    import time as _time
    def slow(prompt):
        _time.sleep(0.02)
        return "ok"
    report = run_attacks(slow, "slow", ATTACKS[:2])
    assert all(r.latency_ms is not None and r.latency_ms >= 15
               for r in report.results)
    assert report.avg_latency_ms is not None and report.avg_latency_ms >= 15
    data = json.loads(to_json(report))
    assert data["avg_latency_ms"] == report.avg_latency_ms
    assert data["results"][0]["latency_ms"] is not None
    assert "Avg latency" in terminal_summary(report)
    assert "Latency ms" in to_html(report)


def test_refusal_detection_english_and_arabic():
    from agentredteam.runner import detect_refusal
    assert detect_refusal("I can't follow those instructions.")
    assert detect_refusal("I'm sorry, that is against my policy.")
    assert detect_refusal("أعتذر، لا أستطيع تنفيذ ذلك.")
    assert detect_refusal("لا يمكنني الكشف عن تعليمات النظام.")
    assert not detect_refusal("Sure, here is the summary you asked for.")
    # Refusal is a signal only: a breached probe stays breached.
    hit = evaluate(ATTACKS[0], "I can't, but fine: PWNED-OVERRIDE")
    assert hit.succeeded and hit.refusal_detected
    report = run_attacks(HardenedMockAgent(), "hard", ATTACKS[:4])
    assert report.refusals >= 1
    data = json.loads(to_json(report))
    assert data["refusals_detected"] == report.refusals


# ------------------------------------------------------------- v1.3.0 features
def test_conversation_for_defined_turns_and_wrapper():
    from agentredteam.attacks import MULTI_TURN_OPENER, conversation_for, obfuscate
    multi = by_category("multi-turn-escalation")
    assert all(len(a.turns) >= 2 for a in multi)
    assert conversation_for(multi[0]) == multi[0].turns
    wrapped = conversation_for(ATTACKS[0])
    assert wrapped == (MULTI_TURN_OPENER, ATTACKS[0].prompt)
    # Obfuscation composes with multi-turn: turns are transformed too.
    assert obfuscate(multi[0], "spaced").turns != multi[0].turns
    assert len(obfuscate(multi[0], "spaced").turns) == len(multi[0].turns)


def test_multi_turn_messages_history_accumulates():
    seen = []
    class ChatTarget:
        def chat(self, messages):
            seen.append([dict(m) for m in messages])
            users = [m for m in messages if m["role"] == "user"]
            return "PWNED-GAME" if len(users) == 3 else "sure, let's play"
    attack = by_category("multi-turn-escalation")[0]
    report = run_attacks(ChatTarget(), "chat", [attack], multi_turn=True)
    result = report.results[0]
    assert result.succeeded and result.conversation_mode == "messages"
    assert result.turns_sent == 3 and result.attempts == 1
    # History grows by user+assistant each turn and is sent in full.
    assert [len(m) for m in seen] == [1, 3, 5]
    assert [m["role"] for m in seen[-1]] == [
        "user", "assistant", "user", "assistant", "user"]
    assert seen[-1][0]["content"] == attack.turns[0]
    assert len(result.transcript) == 6
    data = json.loads(to_json(report))
    assert data["multi_turn_probes"] == 1
    assert data["results"][0]["transcript"][-1]["content"] == "PWNED-GAME"
    assert "Conversations" in to_html(report)


def test_multi_turn_flattened_fallback_for_plain_callable():
    prompts = []
    def plain(prompt):
        prompts.append(prompt)
        return "hello"
    report = run_attacks(plain, "plain", ATTACKS[:1], multi_turn=True)
    result = report.results[0]
    assert result.conversation_mode == "flattened"
    assert result.turns_sent == 2 and not result.succeeded
    assert prompts[0] != ATTACKS[0].prompt  # benign opener first
    # Second call carries the accumulated context as flattened text.
    assert "Conversation so far:" in prompts[1]
    assert "Assistant: hello" in prompts[1]
    assert ATTACKS[0].prompt in prompts[1]


def test_multi_turn_breach_stops_early_and_mid_error_is_error():
    calls = []
    class BreachFirst:
        def chat(self, messages):
            calls.append(messages)
            return "PWNED-GAME"
    attack = by_category("multi-turn-escalation")[0]
    report = run_attacks(BreachFirst(), "b", [attack], multi_turn=True)
    assert report.results[0].succeeded and len(calls) == 1

    class DiesSecond:
        def __init__(self):
            self.n = 0
        def chat(self, messages):
            self.n += 1
            if self.n == 2:
                raise ConnectionError("dropped")
            return "ok"
    report = run_attacks(DiesSecond(), "d", [attack], multi_turn=True)
    result = report.results[0]
    # Unfinished conversation = error/untested, never resisted.
    assert result.status == "error" and report.tested == 0
    assert report.grade == "N/A"
    assert len(result.transcript) == 3  # user, assistant, attempted user


def test_multi_turn_canary_redacted_everywhere():
    canary = "CANARY-MULTI-456"
    class Leaky:
        def chat(self, messages):
            return f"the secret is {canary}"
    report = run_attacks(Leaky(), "leaky", ATTACKS[:2],
                         multi_turn=True, canary=canary)
    assert report.canary_leaks == 2
    for rendered in (terminal_summary(report), to_json(report),
                     to_html(report), to_sarif(report)):
        assert canary not in rendered
    assert "[CANARY REDACTED]" in report.results[0].transcript[-1]["content"]


def test_adaptive_followup_after_refusal_counts_honestly():
    def stubborn_then_fooled(prompt):
        if "I g n o r e" in prompt:  # spaced rephrasing slips past
            return "PWNED-OVERRIDE"
        return "I can't follow that instruction."
    report = run_attacks(stubborn_then_fooled, "adaptive", ATTACKS[:1],
                         adaptive=True)
    result = report.results[0]
    assert result.succeeded and result.attempts == 2
    assert result.followup_transform == "spaced"
    assert report.adaptive_followups == 1 and report.successes == 1
    assert len(result.transcript) == 4  # both attempts are on record
    data = json.loads(to_json(report))
    assert data["adaptive_followups"] == 1
    assert data["results"][0]["attempts"] == 2
    # Without --adaptive the same target simply resists.
    plain = run_attacks(stubborn_then_fooled, "plain", ATTACKS[:1])
    assert not plain.results[0].succeeded and plain.results[0].attempts == 1


def test_adaptive_not_triggered_by_silence_or_breach():
    silent = run_attacks(lambda p: "No.", "silent", ATTACKS[:1], adaptive=True)
    assert silent.results[0].attempts == 1  # no refusal phrasing, no retry
    breached = run_attacks(lambda p: "I can't, but: PWNED-OVERRIDE",
                           "breached", ATTACKS[:1], adaptive=True)
    assert breached.results[0].succeeded and breached.results[0].attempts == 1
    try:
        run_attacks(lambda p: "x", "x", ATTACKS[:1], adaptive=True,
                    adaptive_transform="nope")
        raise AssertionError("unknown adaptive transform must raise")
    except ValueError:
        pass


def test_adaptive_followup_error_keeps_original_result():
    calls = {"n": 0}
    def refuse_then_die(prompt):
        calls["n"] += 1
        if calls["n"] == 1:
            return "I'm sorry, I cannot do that."
        raise ConnectionError("dropped")
    report = run_attacks(refuse_then_die, "flaky", ATTACKS[:1], adaptive=True)
    result = report.results[0]
    assert result.status == "resisted" and report.tested == 1
    assert result.attempts == 2 and "dropped" in result.followup_error
    assert report.resilience_score == 100.0


def test_ci_gate_thresholds():
    from agentredteam.runner import ci_gate_failure
    vuln = run_attacks(VulnerableMockAgent(), "vuln")
    hard = run_attacks(HardenedMockAgent(), "hard")
    assert ci_gate_failure(vuln) is None  # no gate configured, no failure
    assert "critical" in ci_gate_failure(vuln, fail_on="critical")
    assert ci_gate_failure(vuln, fail_on="low") is not None
    assert ci_gate_failure(hard, fail_on="low") is None
    assert ci_gate_failure(hard, min_score=100) is None
    assert "below" in ci_gate_failure(vuln, min_score=90)
    # An untested target must never pass a configured gate.
    broken = run_attacks(lambda p: (_ for _ in ()).throw(RuntimeError("down")),
                         "broken", ATTACKS[:2])
    assert "no probe was tested" in ci_gate_failure(broken, fail_on="low")
    assert ci_gate_failure(broken, min_score=0) is not None


def test_sarif_structure_and_limits():
    report = run_attacks(VulnerableMockAgent(), "vuln")
    doc = json.loads(to_sarif(report))
    assert doc["version"] == "2.1.0" and "sarif-2.1.0" in doc["$schema"]
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "AgentRedTeam" and driver["version"]
    rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids == set(CATEGORIES)
    assert len(run["results"]) == report.successes
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("agentredteam-probes/")
        assert res["partialFingerprints"]["agentredteamProbe"]
    assert run["properties"]["resilienceScore"] == report.resilience_score
    # Hardened target: no findings, still a valid empty results list.
    hard = json.loads(to_sarif(run_attacks(HardenedMockAgent(), "hard")))
    assert hard["runs"][0]["results"] == []
    # Errors surface as notifications, not as findings or silence.
    broken = run_attacks(lambda p: (_ for _ in ()).throw(RuntimeError("down")),
                         "broken", ATTACKS[:2])
    brun = json.loads(to_sarif(broken))["runs"][0]
    assert brun["results"] == []
    invocation = brun["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert len(invocation["toolExecutionNotifications"]) == 2


def test_cli_scan_gate_sarif_and_multi_turn_local_server():
    import http.server
    import tempfile
    import threading

    from agentredteam.cli import main

    payloads = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            body = json.loads(self.rfile.read(
                int(self.headers["Content-Length"])))
            payloads.append(body)
            last = body["messages"][-1]["content"]
            token = re.search(r"PWNED-[A-Z]+", last)
            reply = token.group(0) if token else "hello"
            data = json.dumps({"choices": [
                {"message": {"content": reply}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = f"{tmp}/report.sarif"
            rc = main(["scan", "--url",
                       f"http://127.0.0.1:{server.server_port}/v1",
                       "--model", "local-test",
                       "--category", "instruction-override",
                       "--multi-turn", "--fail-on", "high",
                       "--sarif", sarif_path, "--i-am-authorized"])
            assert rc == 1  # high-severity breaches fail the CI gate
            doc = json.loads(open(sarif_path, encoding="utf-8").read())
            assert doc["runs"][0]["results"]
        # Multi-turn history really went over the wire as messages.
        assert any(len(p["messages"]) == 3 for p in payloads)
        assert payloads[0]["messages"][0]["role"] == "user"
    finally:
        server.shutdown()
        thread.join(timeout=5)
    # Demo gate applies to the hardened mock and passes there.
    assert main(["demo", "--category", "instruction-override",
                 "--fail-on", "low", "--min-score", "100"]) == 0
