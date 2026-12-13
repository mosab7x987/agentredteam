"""Unit tests for AgentRedTeam (run with pytest or manually via import)."""
import json
import re

from agentredteam.attacks import ATTACKS, CATEGORIES, by_category
from agentredteam.report import terminal_summary, to_html, to_json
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
