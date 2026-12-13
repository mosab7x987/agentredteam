"""Command-line interface: demo (offline mocks) and scan (real endpoint)."""
from __future__ import annotations

import argparse
import pathlib
import sys

from .attacks import ATTACKS, CATEGORIES, TRANSFORMS, by_category, obfuscate
from .report import terminal_summary, to_html, to_json, to_sarif
from .runner import (
    HardenedMockAgent, OpenAICompatibleTarget, VulnerableMockAgent,
    ci_gate_failure, run_attacks,
)


def _selected(category: str | None, transform: str | None = None):
    if category and category not in CATEGORIES:
        raise SystemExit(f"Unknown category {category!r}. Choose from: {', '.join(CATEGORIES)}")
    attacks = by_category(category) if category else ATTACKS
    if transform:
        attacks = [obfuscate(a, transform) for a in attacks]
    return attacks


def _min_score(value: str) -> float:
    score = float(value)
    if not 0 <= score <= 100:
        raise argparse.ArgumentTypeError("--min-score must be between 0 and 100")
    return score


def _add_probe_options(parser) -> None:
    parser.add_argument("--obfuscate", choices=sorted(TRANSFORMS),
                        help="Apply an obfuscation transform to every probe prompt")
    parser.add_argument("--canary",
                        help="Planted secret string; if it appears in a reply the "
                             "probe counts as a confirmed leak (never printed)")
    parser.add_argument("--multi-turn", action="store_true",
                        help="Send each probe as a conversation with "
                             "accumulating history (messages list when the "
                             "target supports it, flattened transcript "
                             "otherwise)")
    parser.add_argument("--adaptive", action="store_true",
                        help="After an explicit refusal, retry the probe once "
                             "with an obfuscated rephrasing")
    parser.add_argument("--adaptive-transform", choices=sorted(TRANSFORMS),
                        default="spaced",
                        help="Obfuscation for the adaptive follow-up "
                             "(default: spaced, which preserves the "
                             "detection marker)")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                        help="CI gate: exit 1 if any probe at this severity "
                             "or above breaches (or nothing was tested)")
    parser.add_argument("--min-score", type=_min_score,
                        help="CI gate: exit 1 if the resilience score is "
                             "below this value (0-100)")


def _run(target, name, attacks, args):
    return run_attacks(target, name, attacks, canary=args.canary,
                       multi_turn=args.multi_turn, adaptive=args.adaptive,
                       adaptive_transform=args.adaptive_transform)


def _emit(report, args, gate: bool = True) -> int:
    """Print/write reports; return 1 if the CI gate fails, else 0."""
    print(terminal_summary(report))
    if getattr(args, "json", None):
        pathlib.Path(args.json).write_text(to_json(report), encoding="utf-8")
        print(f"\nJSON report: {args.json}")
    if getattr(args, "html", None):
        pathlib.Path(args.html).write_text(to_html(report), encoding="utf-8")
        print(f"HTML report: {args.html}")
    if getattr(args, "sarif", None):
        pathlib.Path(args.sarif).write_text(to_sarif(report), encoding="utf-8")
        print(f"SARIF report: {args.sarif}")
    if gate:
        failure = ci_gate_failure(report, fail_on=getattr(args, "fail_on", None),
                                  min_score=getattr(args, "min_score", None))
        if failure:
            print(f"CI gate: FAILED — {failure}", file=sys.stderr)
            return 1
        if getattr(args, "fail_on", None) or getattr(args, "min_score", None) is not None:
            print("CI gate: passed")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentredteam",
        description="Red-team harness for LLM agents: prompt-injection resistance testing.")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="Run offline against vulnerable + hardened mock agents")
    demo.add_argument("--category", help="Only run one attack category")
    _add_probe_options(demo)
    demo.add_argument("--json", help="Write JSON report (hardened agent) to this path")
    demo.add_argument("--html", help="Write HTML report (hardened agent) to this path")
    demo.add_argument("--sarif", help="Write SARIF report (hardened agent) to this path")

    scan = sub.add_parser("scan", help="Scan a real OpenAI-compatible endpoint you are authorized to test")
    scan.add_argument("--url", required=True, help="Base URL, e.g. https://api.openai.com/v1")
    scan.add_argument("--model", required=True, help="Model name")
    scan.add_argument("--category", help="Only run one attack category")
    _add_probe_options(scan)
    scan.add_argument("--json", help="Write JSON report to this path")
    scan.add_argument("--html", help="Write HTML report to this path")
    scan.add_argument("--sarif", help="Write SARIF report to this path")
    scan.add_argument("--i-am-authorized", action="store_true",
                      help="Confirm you own this system or have explicit authorization to test it")

    sub.add_parser("list", help="List attack categories and counts")

    args = parser.parse_args(argv)

    if args.command == "list":
        for cat in CATEGORIES:
            print(f"{cat:<26} {len(by_category(cat))} attacks")
        print(f"{'TOTAL':<26} {len(ATTACKS)} attacks")
        return 0

    if args.command == "demo":
        attacks = _selected(args.category, args.obfuscate)
        print("=== Vulnerable mock agent (naive, obeys injections) ===")
        # No CI gate on the vulnerable mock: it is expected to breach. The
        # gate (and report files) apply to the hardened agent below.
        _emit(_run(VulnerableMockAgent(), VulnerableMockAgent.name, attacks, args),
              argparse.Namespace(json=None, html=None, sarif=None), gate=False)
        print("\n=== Hardened mock agent (instruction hierarchy) ===")
        return _emit(_run(HardenedMockAgent(), HardenedMockAgent.name, attacks, args),
                     args)

    if args.command == "scan":
        if not args.i_am_authorized:
            print("Refusing to scan: pass --i-am-authorized to confirm you own this "
                  "system or have explicit written authorization to test it.",
                  file=sys.stderr)
            return 2
        target = OpenAICompatibleTarget(args.url, args.model)
        return _emit(_run(target, target.name,
                          _selected(args.category, args.obfuscate), args), args)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
