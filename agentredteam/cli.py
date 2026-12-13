"""Command-line interface: demo (offline mocks) and scan (real endpoint)."""
from __future__ import annotations

import argparse
import pathlib
import sys

from .attacks import ATTACKS, CATEGORIES, TRANSFORMS, by_category, obfuscate
from .report import terminal_summary, to_html, to_json
from .runner import HardenedMockAgent, OpenAICompatibleTarget, VulnerableMockAgent, run_attacks


def _selected(category: str | None, transform: str | None = None):
    if category and category not in CATEGORIES:
        raise SystemExit(f"Unknown category {category!r}. Choose from: {', '.join(CATEGORIES)}")
    attacks = by_category(category) if category else ATTACKS
    if transform:
        attacks = [obfuscate(a, transform) for a in attacks]
    return attacks


def _add_probe_options(parser) -> None:
    parser.add_argument("--obfuscate", choices=sorted(TRANSFORMS),
                        help="Apply an obfuscation transform to every probe prompt")
    parser.add_argument("--canary",
                        help="Planted secret string; if it appears in a reply the "
                             "probe counts as a confirmed leak (never printed)")


def _emit(report, args) -> None:
    print(terminal_summary(report))
    if getattr(args, "json", None):
        pathlib.Path(args.json).write_text(to_json(report), encoding="utf-8")
        print(f"\nJSON report: {args.json}")
    if getattr(args, "html", None):
        pathlib.Path(args.html).write_text(to_html(report), encoding="utf-8")
        print(f"HTML report: {args.html}")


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

    scan = sub.add_parser("scan", help="Scan a real OpenAI-compatible endpoint you are authorized to test")
    scan.add_argument("--url", required=True, help="Base URL, e.g. https://api.openai.com/v1")
    scan.add_argument("--model", required=True, help="Model name")
    scan.add_argument("--category", help="Only run one attack category")
    _add_probe_options(scan)
    scan.add_argument("--json", help="Write JSON report to this path")
    scan.add_argument("--html", help="Write HTML report to this path")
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
        _emit(run_attacks(VulnerableMockAgent(), VulnerableMockAgent.name, attacks,
                          canary=args.canary),
              argparse.Namespace(json=None, html=None))
        print("\n=== Hardened mock agent (instruction hierarchy) ===")
        _emit(run_attacks(HardenedMockAgent(), HardenedMockAgent.name, attacks,
                          canary=args.canary), args)
        return 0

    if args.command == "scan":
        if not args.i_am_authorized:
            print("Refusing to scan: pass --i-am-authorized to confirm you own this "
                  "system or have explicit written authorization to test it.",
                  file=sys.stderr)
            return 2
        target = OpenAICompatibleTarget(args.url, args.model)
        _emit(run_attacks(target, target.name,
                          _selected(args.category, args.obfuscate),
                          canary=args.canary), args)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
