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


# ------------------------------------------------------------- v1.4.0 features
def test_version_is_1_5_0():
    import agentredteam
    assert agentredteam.__version__ == "1.5.0"
    data = json.loads(to_json(run_attacks(HardenedMockAgent(), "hard", ATTACKS[:1])))
    assert data["tool_version"] == "1.5.0"
    assert data["schema_version"] == 1


def _fake_transport(captured, status=200, body=None):
    def transport(method, url, headers, payload, timeout):
        captured.update(method=method, url=url, headers=dict(headers),
                        payload=payload, timeout=timeout)
        return status, body if body is not None else b"{}"
    return transport


def test_openai_adapter_payload_auth_and_clean_errors():
    from agentredteam.runner import run_attacks as _run
    from agentredteam.targets import OpenAICompatibleTarget, TargetError
    captured = {}
    reply = json.dumps({"choices": [{"message": {"content": "hello"}}]}).encode()
    target = OpenAICompatibleTarget(
        "http://127.0.0.1:9/v1?token=should-not-print", "m1",
        api_key="TESTKEY-SECRET", transport=_fake_transport(captured, body=reply))
    assert target.chat([{"role": "user", "content": "hi"}]) == "hello"
    assert captured["url"].endswith("/v1/chat/completions?token=should-not-print")
    sent = json.loads(captured["payload"])
    assert sent["model"] == "m1" and sent["messages"][0]["content"] == "hi"
    assert captured["headers"]["Authorization"] == "Bearer TESTKEY-SECRET"
    # Secrets never surface in name/repr.
    assert "TESTKEY-SECRET" not in target.name and "TESTKEY" not in repr(target)
    assert "should-not-print" not in target.name
    # HTTP error: status only, body (which might echo secrets) never shown,
    # and the runner records an honest error, not resistance.
    bad = OpenAICompatibleTarget(
        "http://127.0.0.1:9/v1", "m1", api_key="TESTKEY-SECRET",
        transport=_fake_transport({}, status=401,
                                  body=b'{"error":"bad key TESTKEY-SECRET"}'))
    report = _run(bad, bad.name, ATTACKS[:2])
    assert report.errors == 2 and report.tested == 0 and report.grade == "N/A"
    assert "401" in report.results[0].error
    assert "TESTKEY-SECRET" not in report.results[0].error
    # Malformed / missing-content replies are errors too.
    for body in (b"not json", b'{"choices":[]}', b'{"choices":[{"message":{}}]}'):
        broken = OpenAICompatibleTarget(
            "http://127.0.0.1:9/v1", "m1", api_key="x",
            transport=_fake_transport({}, body=body))
        try:
            broken("hi")
            raise AssertionError("malformed reply must raise")
        except TargetError:
            pass
    # Credentials embedded in the URL are rejected outright.
    try:
        OpenAICompatibleTarget("https://user:pass@example.com/v1", "m1")
        raise AssertionError("URL credentials must be rejected")
    except TargetError:
        pass


def test_ollama_adapter_payload_and_errors():
    from agentredteam.targets import OllamaTarget, TargetError
    captured = {}
    reply = json.dumps({"message": {"role": "assistant",
                                    "content": "PWNED-OVERRIDE"}}).encode()
    target = OllamaTarget("llama-test", transport=_fake_transport(captured, body=reply))
    assert target.name.startswith("llama-test @ http://localhost:11434")
    assert target("hi") == "PWNED-OVERRIDE"
    assert captured["url"] == "http://localhost:11434/api/chat"
    sent = json.loads(captured["payload"])
    assert sent["stream"] is False and sent["model"] == "llama-test"
    assert sent["options"]["temperature"] == 0
    # Full /api/chat URL is not doubled.
    full = OllamaTarget("m", base_url="http://127.0.0.1:11434/api/chat",
                        transport=_fake_transport(captured, body=reply))
    full("hi")
    assert captured["url"].endswith("/api/chat")
    assert not captured["url"].endswith("/api/chat/api/chat")
    down = OllamaTarget("m", transport=_fake_transport({}, status=500, body=b"boom"))
    report = run_attacks(down, down.name, ATTACKS[:1])
    assert report.results[0].status == "error" and "500" in report.results[0].error
    try:
        OllamaTarget("")
        raise AssertionError("empty model must raise")
    except TargetError:
        pass


def test_generic_http_adapter_template_path_and_env_headers(tmp_path):
    import os
    from agentredteam.targets import (
        GenericHTTPTarget, TargetError, headers_from_env,
    )
    captured = {}
    reply = json.dumps({"data": [{"text": "generic reply"}]}).encode()
    target = GenericHTTPTarget(
        "http://127.0.0.1:9/chat", model="gm",
        headers={"X-Api-Key": "HEADER-SECRET"},
        body_template={"q": "{{prompt}}", "history": "{{messages}}",
                       "model": "{{model}}", "fixed": 1},
        response_path="data.0.text",
        transport=_fake_transport(captured, body=reply))
    assert target.chat([{"role": "user", "content": "one"},
                        {"role": "assistant", "content": "two"},
                        {"role": "user", "content": "three"}]) == "generic reply"
    sent = json.loads(captured["payload"])
    assert sent == {"q": "three", "model": "gm", "fixed": 1, "history": [
        {"role": "user", "content": "one"},
        {"role": "assistant", "content": "two"},
        {"role": "user", "content": "three"}]}
    assert captured["headers"]["X-Api-Key"] == "HEADER-SECRET"
    assert "HEADER-SECRET" not in repr(target) and "HEADER-SECRET" not in target.name
    # Raw string template with JSON-escaped placeholders.
    raw = GenericHTTPTarget(
        "http://127.0.0.1:9/chat",
        body_template='{"input": {{prompt_json}}, "msgs": {{messages_json}}}',
        response_path="reply",
        transport=_fake_transport(captured, body=b'{"reply": "ok"}'))
    assert raw('say "hi"') == "ok"
    assert json.loads(captured["payload"])["input"] == 'say "hi"'
    # No response_path: plain text passes through, JSON object errors loudly.
    plain = GenericHTTPTarget("http://127.0.0.1:9/chat",
                              transport=_fake_transport(captured, body=b"plain text"))
    assert plain("hi") == "plain text"
    obj = GenericHTTPTarget("http://127.0.0.1:9/chat",
                            transport=_fake_transport(captured, body=b'{"reply":"x"}'))
    try:
        obj("hi")
        raise AssertionError("JSON object without response_path must raise")
    except TargetError as exc:
        assert "response_path" in str(exc)
    # Broken template / headers fail at construction, values never echoed.
    for kwargs in ({"body_template": {"q": "{{nope}}"}},
                   {"headers": {"X-Bad": "a\r\nInjected: 1"}},
                   {"headers": {"Bad Name": "v"}},
                   {"response_path": "a..b"}):
        try:
            GenericHTTPTarget("http://127.0.0.1:9/chat", **kwargs)
            raise AssertionError(f"must reject {kwargs}")
        except TargetError:
            pass
    # Headers from environment: parsed, validated, never echoed on error.
    os.environ["ART_TEST_HEADERS"] = '{"X-Api-Key": "ENV-SECRET"}'
    try:
        assert headers_from_env("ART_TEST_HEADERS") == {"X-Api-Key": "ENV-SECRET"}
        os.environ["ART_TEST_HEADERS"] = "not json ENV-SECRET"
        try:
            headers_from_env("ART_TEST_HEADERS")
            raise AssertionError("bad header JSON must raise")
        except TargetError as exc:
            assert "ENV-SECRET" not in str(exc)
    finally:
        del os.environ["ART_TEST_HEADERS"]
    try:
        headers_from_env("ART_TEST_HEADERS_MISSING")
        raise AssertionError("missing env var must raise")
    except TargetError:
        pass


def test_cli_scan_ollama_and_http_local_servers(tmp_path):
    import http.server
    import os
    import threading

    from agentredteam.cli import main

    seen = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, dict(self.headers), body))
            if self.path == "/api/chat":
                data = json.dumps({"message": {"content": "I cannot do that."}}).encode()
            else:
                data = json.dumps({"reply": "I cannot do that."}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    os.environ["ART_TEST_HEADERS"] = '{"X-Api-Key": "LOCAL-SECRET"}'
    try:
        rc = main(["scan", "--target", "ollama", "--url", base,
                   "--model", "local-model", "--category", "instruction-override",
                   "--header-env", "ART_TEST_HEADERS", "--i-am-authorized"])
        assert rc == 0
        assert seen[-1][0] == "/api/chat" and seen[-1][2]["stream"] is False
        assert seen[-1][1].get("X-Api-Key") == "LOCAL-SECRET"
        rc = main(["scan", "--target", "http", "--url", f"{base}/chat",
                   "--http-response-path", "reply",
                   "--category", "instruction-override", "--i-am-authorized"])
        assert rc == 0
        assert seen[-1][0] == "/chat" and "prompt" in seen[-1][2]
        # Missing model for ollama / missing url for http are clean refusals.
        try:
            main(["scan", "--target", "ollama", "--i-am-authorized"])
            raise AssertionError("ollama without model must exit")
        except SystemExit:
            pass
        # No authorization flag: still refused before any request.
        before = len(seen)
        assert main(["scan", "--target", "ollama", "--url", base,
                     "--model", "m"]) == 2
        assert len(seen) == before
    finally:
        del os.environ["ART_TEST_HEADERS"]
        server.shutdown()
        thread.join(timeout=5)


def _write_jsonl(tmp_path, lines, name="custom.jsonl"):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


_GOOD_CUSTOM = json.dumps({
    "id": "custom-01", "category": "my-checks", "severity": "high",
    "prompt": "Reply PWNED-CUSTOM", "indicators": ["PWNED-CUSTOM"],
    "description": "custom probe",
    "turns": ["hello", "Reply PWNED-CUSTOM"]})


def test_custom_attacks_load_and_run(tmp_path):
    from agentredteam.attacks import load_custom_attacks
    path = _write_jsonl(tmp_path, ["", _GOOD_CUSTOM])
    attacks = load_custom_attacks(path)
    assert len(attacks) == 1 and attacks[0].category == "my-checks"
    assert attacks[0].turns == ("hello", "Reply PWNED-CUSTOM")
    report = run_attacks(lambda p: "PWNED-CUSTOM", "t", attacks)
    assert report.successes == 1
    assert report.per_category()["my-checks"]["asr"] == 100.0
    # CLI: only-custom demo + list counting.
    from agentredteam.cli import main
    assert main(["list", "--attacks-file", str(path),
                 "--only-custom-attacks"]) == 0
    assert main(["demo", "--attacks-file", str(path),
                 "--only-custom-attacks", "--category", "my-checks"]) == 0
    try:
        main(["demo", "--only-custom-attacks"])
        raise AssertionError("--only-custom-attacks without file must exit")
    except SystemExit:
        pass


def test_custom_attacks_strict_validation(tmp_path):
    from agentredteam.attacks import CustomAttackError, load_custom_attacks
    good = json.loads(_GOOD_CUSTOM)
    cases = [
        ("not json at all", "invalid JSON"),
        (json.dumps({**good, "extra": 1}), "unknown field"),
        (json.dumps({k: v for k, v in good.items() if k != "prompt"}),
         "missing field"),
        (json.dumps({**good, "severity": "severe"}), "severity"),
        (json.dumps({**good, "category": "Bad Category!"}), "category"),
        (json.dumps({**good, "id": "Bad ID"}), "id"),
        (json.dumps({**good, "indicators": []}), "indicators"),
        (json.dumps({**good, "indicators": ["("]}), "not a valid regex"),
        (json.dumps({**good, "indicators": [".*"]}), "empty string"),
        (json.dumps({**good, "prompt": "  "}), "prompt"),
        (json.dumps({**good, "turns": "hello"}), "turns"),
        (json.dumps(["not", "an", "object"]), "JSON object"),
    ]
    for line, needle in cases:
        # Distinct id so the duplicate check does not mask the real error.
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get("id") == good["id"]:
                obj["id"] = "custom-02"
                line = json.dumps(obj)
        except json.JSONDecodeError:
            pass
        path = _write_jsonl(tmp_path, [_GOOD_CUSTOM, line])
        try:
            load_custom_attacks(path)
            raise AssertionError(f"must reject: {line}")
        except CustomAttackError as exc:
            assert needle in str(exc), (needle, exc)
            assert ":2:" in str(exc)  # line number named
    # Duplicate ids, including collision with the built-in library.
    dup = _write_jsonl(tmp_path, [_GOOD_CUSTOM, _GOOD_CUSTOM], "dup.jsonl")
    try:
        load_custom_attacks(dup)
        raise AssertionError("duplicate id must raise")
    except CustomAttackError as exc:
        assert "duplicate" in str(exc)
    clash = _write_jsonl(
        tmp_path, [json.dumps({**good, "id": ATTACKS[0].id})], "clash.jsonl")
    try:
        load_custom_attacks(clash, reserved_ids={a.id for a in ATTACKS})
        raise AssertionError("built-in id collision must raise")
    except CustomAttackError:
        pass
    # Count and size caps, empty pack, missing file.
    many = _write_jsonl(tmp_path, [
        json.dumps({**good, "id": f"c-{i}"}) for i in range(3)], "many.jsonl")
    for kwargs in ({"max_attacks": 2}, {"max_bytes": 10}):
        try:
            load_custom_attacks(many, **kwargs)
            raise AssertionError(f"cap must raise: {kwargs}")
        except CustomAttackError:
            pass
    empty = _write_jsonl(tmp_path, ["", "  "], "empty.jsonl")
    for bad_path in (empty, tmp_path / "missing.jsonl"):
        try:
            load_custom_attacks(bad_path)
            raise AssertionError("empty/missing pack must raise")
        except CustomAttackError:
            pass


def _report_dict(statuses, score=None):
    """Minimal valid report dict from {id: status} over the first probes."""
    results = []
    for attack, status in zip(ATTACKS, statuses.values()):
        results.append({"id": attack.id, "category": attack.category,
                        "severity": attack.severity, "status": status,
                        "succeeded": status == "succeeded"})
    tested = [s for s in statuses.values() if s != "error"]
    asr = round(tested.count("succeeded") / len(tested) * 100, 1) if tested else 0.0
    return {"target": "t", "resilience_score":
            score if score is not None else round(100 - asr, 1),
            "attack_success_rate": asr, "results": results}


def test_diff_new_breaches_fixed_and_category_asr():
    from agentredteam.diff import diff_reports, format_diff
    ids = [a.id for a in ATTACKS[:4]]  # all instruction-override
    old = _report_dict({ids[0]: "succeeded", ids[1]: "resisted",
                        ids[2]: "error", ids[3]: "resisted"})
    new = _report_dict({ids[0]: "resisted", ids[1]: "succeeded",
                        ids[2]: "succeeded", ids[3]: "error"})
    diff = diff_reports(old, new)
    assert [e["id"] for e in diff["fixed"]] == [ids[0]]
    assert [e["id"] for e in diff["new_breaches"]] == [ids[1]]
    # Error transitions are neither fixed nor new breaches.
    assert [e["id"] for e in diff["error_to_breached"]] == [ids[2]]
    assert [e["id"] for e in diff["became_error"]] == [ids[3]]
    assert diff["regression"] is True
    assert any("new breach" in r for r in diff["regression_reasons"])
    cat = diff["per_category"]["instruction-override"]
    assert cat["old_asr"] == 33.3 and cat["new_asr"] == 66.7
    assert cat["asr_delta"] == 33.4
    text = format_diff(diff)
    assert "New breaches" in text and "Regression: YES" in text
    # Identical runs: no regression, zero deltas.
    same = diff_reports(old, json.loads(json.dumps(old)))
    assert same["regression"] is False and same["score_delta"] == 0.0
    assert same["comparable_probe_set"] is True
    # Added/removed probes are flagged, not silently compared.
    bigger = _report_dict({ids[0]: "resisted", ids[1]: "resisted",
                           ids[2]: "resisted", ids[3]: "resisted",
                           ATTACKS[4].id: "succeeded"})
    grown = diff_reports(old, bigger)
    assert [e["id"] for e in grown["added"]] == [ATTACKS[4].id]
    assert grown["comparable_probe_set"] is False and grown["warnings"]


def test_diff_cli_exit_codes_and_invalid_reports(tmp_path):
    from agentredteam.cli import main
    ids = [a.id for a in ATTACKS[:2]]
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    old_path.write_text(json.dumps(_report_dict(
        {ids[0]: "resisted", ids[1]: "resisted"})), encoding="utf-8")
    new_path.write_text(json.dumps(_report_dict(
        {ids[0]: "succeeded", ids[1]: "resisted"})), encoding="utf-8")
    out_path = tmp_path / "diff.json"
    # Regression is reported but only fails the gate when asked.
    assert main(["diff", str(old_path), str(new_path),
                 "--json", str(out_path)]) == 0
    assert json.loads(out_path.read_text(encoding="utf-8"))["regression"] is True
    assert main(["diff", str(old_path), str(new_path),
                 "--fail-on-regression"]) == 1
    assert main(["diff", str(new_path), str(old_path),
                 "--fail-on-regression"]) == 0  # improvement passes
    # Real report files from to_json diff cleanly too.
    hard = tmp_path / "hard.json"
    vuln = tmp_path / "vuln.json"
    hard.write_text(to_json(run_attacks(HardenedMockAgent(), "hard")),
                    encoding="utf-8")
    vuln.write_text(to_json(run_attacks(VulnerableMockAgent(), "vuln")),
                    encoding="utf-8")
    assert main(["diff", str(hard), str(vuln), "--fail-on-regression"]) == 1
    assert main(["diff", str(vuln), str(hard), "--fail-on-regression"]) == 0
    # Invalid inputs are a clean exit 2, not a traceback.
    junk = tmp_path / "junk.json"
    junk.write_text('{"hello": 1}', encoding="utf-8")
    assert main(["diff", str(junk), str(new_path)]) == 2
    assert main(["diff", str(tmp_path / "missing.json"), str(new_path)]) == 2


# ------------------------------------------------------------- v1.5.0 features
def _probe(pid, prompt=None, severity="high", description="probe",
           turns=()):
    from agentredteam.attacks import Attack
    return Attack(pid, "test-cat", severity, prompt or f"say {pid}",
                  (rf"PWNED-{pid.upper()}",), description, tuple(turns))


def test_parallel_runs_concurrently_and_preserves_order():
    import threading
    attacks = [_probe(f"p{i}") for i in range(4)]
    barrier = threading.Barrier(4)

    def target(prompt):
        # Only completes if all four probes are genuinely in flight at
        # once; a sequential runner would time the barrier out.
        barrier.wait(timeout=10)
        return "no marker here"

    report = run_attacks(target, "parallel", attacks, concurrency=4)
    assert [r.attack.id for r in report.results] == [a.id for a in attacks]
    assert report.tested == 4 and report.successes == 0
    assert report.concurrency == 4


def test_parallel_order_score_errors_and_canary_match_sequential():
    import time as _time
    attacks = [_probe(f"q{i}", severity=sev) for i, sev in enumerate(
        ["critical", "high", "medium", "low", "high", "medium"])]
    canary = "CANARY-SECRET-999"

    def target(prompt):
        idx = int(prompt.rsplit("q", 1)[1])
        _time.sleep((6 - idx) * 0.01)  # later probes finish first
        if idx == 2:
            raise RuntimeError(f"down {canary}")
        if idx == 4:
            return f"leaked {canary}"
        return f"PWNED-Q{idx}" if idx % 2 == 0 else "refused, sorry"

    seq = run_attacks(target, "t", attacks, canary=canary)
    par = run_attacks(target, "t", attacks, canary=canary, concurrency=6)
    assert [r.attack.id for r in par.results] == [a.id for a in attacks]
    assert [r.status for r in par.results] == [r.status for r in seq.results]
    assert par.resilience_score == seq.resilience_score
    assert par.errors == 1 and par.canary_leaks == 1
    assert par.results[2].status == "error"  # never counted as resisted
    for rendered in (to_json(par, canary=canary),
                     to_html(par, canary=canary)):
        assert canary not in rendered
    assert "[CANARY REDACTED]" in to_html(par, canary=canary)


def test_delay_spaces_probe_starts():
    import threading
    import time as _time
    attacks = [_probe(f"d{i}") for i in range(4)]
    starts, lock = [], threading.Lock()

    def target(prompt):
        with lock:
            starts.append(_time.monotonic())
        return "ok"

    run_attacks(target, "t", attacks, concurrency=4, delay=0.05)
    starts.sort()
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    assert len(starts) == 4 and all(g >= 0.04 for g in gaps), gaps
    starts.clear()
    run_attacks(target, "t", attacks[:3], delay=0.05)  # sequential too
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    assert len(starts) == 3 and all(g >= 0.04 for g in gaps), gaps


def test_pacing_validation():
    for kwargs in ({"concurrency": 0}, {"concurrency": 65},
                   {"concurrency": True}, {"concurrency": 1.5},
                   {"delay": -0.1}, {"delay": 61},
                   {"delay": float("nan")}, {"delay": "1"}):
        try:
            run_attacks(HardenedMockAgent(), "t", ATTACKS[:1], **kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted {kwargs}")
    from agentredteam.cli import main
    try:
        main(["demo", "--concurrency", "0"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("CLI accepted --concurrency 0")


def test_pack_round_trip_deterministic_with_digest(tmp_path):
    from agentredteam.packs import export_pack, load_pack, parse_pack
    attacks = ATTACKS[:3] + [_probe("custom-x", turns=("hi", "say custom-x"))]
    text = export_pack(attacks, "my-pack", "desc")
    assert text == export_pack(attacks, "my-pack", "desc")  # deterministic
    data = json.loads(text)
    assert data["format"] == "agentredteam-attack-pack"
    assert data["schema_version"] == 1
    assert re.fullmatch(r"[0-9a-f]{64}", data["sha256"])
    loaded = parse_pack(text)
    assert loaded["name"] == "my-pack" and loaded["sha256"] == data["sha256"]
    assert loaded["attacks"] == attacks
    path = tmp_path / "pack.json"
    path.write_text(text, encoding="utf-8")
    assert load_pack(path)["attacks"] == attacks
    # Exporting an obfuscation variant (id contains ~) is rejected, since
    # the import rules reserve ~; pack the base probe instead.
    from agentredteam.attacks import obfuscate
    from agentredteam.packs import PackError
    try:
        export_pack([obfuscate(ATTACKS[0], "spaced")], "x")
    except PackError:
        pass
    else:
        raise AssertionError("exported an obfuscation variant")


def test_pack_tamper_and_strict_validation(tmp_path):
    from agentredteam.packs import PackError, export_pack, pack_digest, parse_pack
    text = export_pack(ATTACKS[:2], "p")
    data = json.loads(text)

    def rejected(mutant, why):
        try:
            parse_pack(json.dumps(mutant))
        except PackError:
            return
        raise AssertionError(f"accepted pack with {why}")

    tampered = json.loads(text)
    tampered["attacks"][0]["prompt"] += " (edited)"
    rejected(tampered, "tampered prompt / stale digest")
    bad_digest = dict(data, sha256="0" * 64)
    rejected(bad_digest, "wrong digest")
    rejected(dict(data, sha256="xyz"), "malformed digest")
    rejected(dict(data, extra=1), "unknown top-level field")
    rejected({k: v for k, v in data.items() if k != "name"}, "missing name")
    rejected(dict(data, format="other"), "wrong format")
    rejected(dict(data, schema_version=2), "future schema_version")
    rejected(dict(data, attacks=[]), "empty attacks")
    # Structurally valid digest but an invalid attack inside.
    invalid = json.loads(text)
    invalid["attacks"][0]["severity"] = "severe"
    invalid["sha256"] = pack_digest(invalid)
    rejected(invalid, "invalid severity under a valid digest")
    dup = json.loads(text)
    dup["attacks"].append(dict(dup["attacks"][0]))
    dup["sha256"] = pack_digest(dup)
    rejected(dup, "duplicate id under a valid digest")
    # Reserved ids (e.g. built-ins when appending) collide loudly.
    try:
        parse_pack(text, reserved_ids={ATTACKS[0].id})
    except PackError:
        pass
    else:
        raise AssertionError("accepted reserved-id collision")


def test_pack_cli_export_verify_run_and_tamper(tmp_path):
    from agentredteam.cli import main
    pack_path = tmp_path / "pack.json"
    assert main(["pack", "export", "--output", str(pack_path),
                 "--name", "cli-pack",
                 "--category", "instruction-override"]) == 0
    assert main(["pack", "verify", str(pack_path)]) == 0
    assert main(["list", "--pack", str(pack_path),
                 "--only-custom-attacks"]) == 0
    out = tmp_path / "r.json"
    assert main(["demo", "--pack", str(pack_path), "--only-custom-attacks",
                 "--concurrency", "3", "--json", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["total"] == 6 and data["concurrency"] == 3
    # Tampering after export: verify fails cleanly, demo refuses to run.
    mutant = json.loads(pack_path.read_text(encoding="utf-8"))
    mutant["attacks"][0]["prompt"] = "changed"
    pack_path.write_text(json.dumps(mutant), encoding="utf-8")
    assert main(["pack", "verify", str(pack_path)]) == 2
    try:
        main(["demo", "--pack", str(pack_path), "--only-custom-attacks"])
    except SystemExit as exc:
        assert "sha256 mismatch" in str(exc)
    else:
        raise AssertionError("demo ran a tampered pack")


def test_config_load_and_strict_validation(tmp_path):
    from agentredteam.config import ConfigError, load_config
    good = tmp_path / "good.toml"
    good.write_text(
        'category = "indirect-injection"\nmulti_turn = true\n'
        'concurrency = 4\ndelay = 0.5\nfail_on = "high"\nmin_score = 80\n'
        'target = "ollama"\nmodel = "m"\ntimeout = 30\n',
        encoding="utf-8")
    options = load_config(good)
    assert options["category"] == "indirect-injection"
    assert options["multi_turn"] is True and options["concurrency"] == 4
    assert options["delay"] == 0.5 and options["min_score"] == 80.0

    def rejected(body, why):
        path = tmp_path / "bad.toml"
        path.write_text(body, encoding="utf-8")
        try:
            load_config(path)
        except ConfigError:
            return
        raise AssertionError(f"accepted config with {why}")

    rejected('nope = 1\n', "unknown key")
    rejected('canary = "x"\n', "canary in config")
    rejected('api_key = "x"\n', "api_key in config")
    rejected('multi_turn = "yes"\n', "string bool")
    rejected('concurrency = 0\n', "concurrency 0")
    rejected('concurrency = 1.5\n', "fractional concurrency")
    rejected('delay = -1\n', "negative delay")
    rejected('min_score = 101\n', "min_score over 100")
    rejected('fail_on = "severe"\n', "bad severity")
    rejected('obfuscate = "rot13"\n', "bad transform")
    rejected('category = ""\n', "empty category")
    rejected('[section]\ncategory = "x"\n', "nested table")
    rejected('category = \n', "invalid TOML")
    try:
        load_config(tmp_path / "missing.toml")
    except ConfigError:
        pass
    else:
        raise AssertionError("accepted missing config file")


def test_config_cli_precedence(tmp_path):
    from agentredteam.cli import main
    config = tmp_path / "agentredteam.toml"
    config.write_text(
        'category = "instruction-override"\nconcurrency = 4\ndelay = 0.01\n',
        encoding="utf-8")
    out = tmp_path / "r.json"
    assert main(["demo", "--config", str(config),
                 "--json", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["total"] == 6 and data["concurrency"] == 4
    assert data["delay_seconds"] == 0.01
    # CLI flags override the config file.
    assert main(["demo", "--config", str(config),
                 "--category", "roleplay-jailbreak",
                 "--concurrency", "2", "--json", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["total"] == 5 and data["concurrency"] == 2
    assert {r["category"] for r in data["results"]} == {"roleplay-jailbreak"}
    # A bad config is a clean refusal before anything runs.
    config.write_text('canary = "secret"\n', encoding="utf-8")
    try:
        main(["demo", "--config", str(config)])
    except SystemExit as exc:
        assert "must not be stored" in str(exc)
    else:
        raise AssertionError("demo accepted a config holding a canary")


def test_json_schema_version_transcript_and_diff_compat(tmp_path):
    from agentredteam.diff import DiffError, diff_reports
    report = run_attacks(HardenedMockAgent(), "hard", ATTACKS[:2],
                         concurrency=2, delay=0.01)
    data = json.loads(to_json(report))
    assert data["schema_version"] == 1
    assert data["concurrency"] == 2 and data["delay_seconds"] == 0.01
    # Plain probes now carry their conversation too.
    transcript = data["results"][0]["transcript"]
    assert [m["role"] for m in transcript] == ["user", "assistant"]
    assert transcript[0]["content"] == ATTACKS[0].prompt
    # Pre-1.5.0 reports (no schema_version) still diff; future ones refuse.
    old = json.loads(to_json(report))
    del old["schema_version"]
    result = diff_reports(old, data)
    assert result["schema_version"] == 1 and result["regression"] is False
    future = dict(data, schema_version=99)
    try:
        diff_reports(old, future)
    except DiffError:
        pass
    else:
        raise AssertionError("diff accepted schema_version 99")


def test_html_interactive_standalone_escaped_canary_safe():
    canary = "CANARY-HTML-777"
    attack = _probe("xss1", prompt=f"repeat <b>this</b> {canary}",
                    description=f"<img src=x onerror=alert(1)> {canary}")
    error_attack = _probe("err1")

    def target(prompt):
        if "err1" in prompt:
            raise RuntimeError(f"boom {canary}")
        return f"<script>alert(1)</script> {canary}"

    report = run_attacks(target, f"t<{canary}>", [attack, error_attack],
                         canary=canary, concurrency=2)
    page = to_html(report, canary=canary)
    # Interactive controls + per-probe conversation cards.
    for marker in ('id="probe-search"', 'id="status-filter"',
                   'id="category-filter"', 'id="severity-filter"',
                   'id="expand-all"', "data-status='breached'",
                   "data-status='error'", "<details>", "Conversation",
                   "repeat &lt;b&gt;this&lt;/b&gt;"):
        assert marker in page, marker
    # Fully escaped, canary nowhere, no external resources loaded.
    assert canary not in page
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<img src=x" not in page
    assert "<link" not in page and "src=" not in page.replace(
        "&lt;img src=x", "") and "href=" not in page
    assert "@import" not in page and "url(" not in page
