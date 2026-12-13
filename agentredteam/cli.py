"""Command-line interface: demo (offline mocks), scan (real endpoint),
list (attack library), diff (compare two JSON reports), and pack
(export/verify portable attack packs)."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys

from .attacks import (
    ATTACKS, TRANSFORMS, CustomAttackError, load_custom_attacks,
    obfuscate,
)
from .config import ConfigError, load_config
from .diff import DiffError, diff_reports, format_diff, load_report
from .packs import PackError, load_pack, write_pack
from .report import terminal_summary, to_html, to_json, to_sarif
from .runner import (
    DEFAULT_MAX_RESPONSE_CHARS, MAX_CONCURRENCY, MAX_DELAY_SECONDS,
    MAX_MAX_RESPONSE_CHARS, MIN_MAX_RESPONSE_CHARS, HardenedMockAgent,
    VulnerableMockAgent, ci_gate_failure, run_attacks,
)
from .targets import (
    MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES_LIMIT, MAX_TIMEOUT_SECONDS,
    MIN_RESPONSE_BYTES, GenericHTTPTarget, OllamaTarget,
    OpenAICompatibleTarget, TargetError, headers_from_env,
)

_HEADERS_ENV = "AGENTREDTEAM_HTTP_HEADERS_JSON"


def _selected(category=None, transform=None, attacks_file=None,
              only_custom=False, pack_file=None):
    """Built-in probes (+ custom JSONL / pack), category-filtered/obfuscated.

    Custom sources are fully validated (pack digest included) here, before
    anything is sent to a target.
    """
    if only_custom and not (attacks_file or pack_file):
        raise SystemExit("--only-custom-attacks requires --attacks-file "
                         "and/or --pack")
    attacks = [] if only_custom else list(ATTACKS)
    if attacks_file:
        try:
            attacks += load_custom_attacks(
                attacks_file,
                reserved_ids={a.id for a in attacks})
        except CustomAttackError as exc:
            raise SystemExit(f"Custom attacks: {exc}") from None
    if pack_file:
        try:
            attacks += load_pack(
                pack_file,
                reserved_ids={a.id for a in attacks})["attacks"]
        except PackError as exc:
            raise SystemExit(f"Attack pack: {exc}") from None
    if category:
        available = sorted({a.category for a in attacks})
        if category not in available:
            raise SystemExit(f"Unknown category {category!r}. "
                             f"Choose from: {', '.join(available)}")
        attacks = [a for a in attacks if a.category == category]
    if transform:
        attacks = [obfuscate(a, transform) for a in attacks]
    if not attacks:
        raise SystemExit("No attacks selected.")
    return attacks


def _min_score(value: str) -> float:
    score = float(value)
    if not 0 <= score <= 100:
        raise argparse.ArgumentTypeError("--min-score must be between 0 and 100")
    return score


def _concurrency(value: str) -> int:
    count = int(value)
    if not 1 <= count <= MAX_CONCURRENCY:
        raise argparse.ArgumentTypeError(
            f"--concurrency must be between 1 and {MAX_CONCURRENCY}")
    return count


def _timeout(value: str) -> float:
    seconds = float(value)
    if not 0 < seconds <= MAX_TIMEOUT_SECONDS:  # also rejects nan/inf
        raise argparse.ArgumentTypeError(
            f"--timeout must be in (0, {MAX_TIMEOUT_SECONDS}] seconds")
    return seconds


def _bounded_int(label, lo, hi):
    def parse(value: str) -> int:
        count = int(value)
        if not lo <= count <= hi:
            raise argparse.ArgumentTypeError(
                f"{label} must be between {lo} and {hi}")
        return count
    return parse


def _delay(value: str) -> float:
    seconds = float(value)
    if not 0 <= seconds <= MAX_DELAY_SECONDS:
        raise argparse.ArgumentTypeError(
            f"--delay must be between 0 and {MAX_DELAY_SECONDS:g} seconds")
    return seconds


def _add_probe_options(parser) -> None:
    # Options that a --config file may also set default to None here so
    # "flag absent" is distinguishable from an explicit value; _resolve
    # applies CLI > config > built-in default.
    parser.add_argument("--config", metavar="FILE",
                        help="TOML config file with common options "
                             "(CLI flags override it; secrets never "
                             "belong in it — see examples/agentredteam.toml)")
    parser.add_argument("--obfuscate", choices=sorted(TRANSFORMS),
                        help="Apply an obfuscation transform to every probe prompt")
    parser.add_argument("--canary",
                        help="Planted secret string; if it appears in a reply the "
                             "probe counts as a confirmed leak (never printed)")
    parser.add_argument("--multi-turn", action="store_true", default=None,
                        help="Send each probe as a conversation with "
                             "accumulating history (messages list when the "
                             "target supports it, flattened transcript "
                             "otherwise)")
    parser.add_argument("--adaptive", action="store_true", default=None,
                        help="After an explicit refusal, retry the probe once "
                             "with an obfuscated rephrasing")
    parser.add_argument("--adaptive-transform", choices=sorted(TRANSFORMS),
                        help="Obfuscation for the adaptive follow-up "
                             "(default: spaced, which preserves the "
                             "detection marker)")
    parser.add_argument("--concurrency", type=_concurrency, metavar="N",
                        help="Run up to N probes at once (1-64, default: 1 "
                             "= sequential; results keep input order)")
    parser.add_argument("--delay", type=_delay, metavar="SECONDS",
                        help="Minimum interval between probe starts, in "
                             "seconds (0-60, default: 0)")
    parser.add_argument(
        "--max-response-chars",
        type=_bounded_int("--max-response-chars", MIN_MAX_RESPONSE_CHARS,
                          MAX_MAX_RESPONSE_CHARS),
        metavar="N",
        help="Cap each reply at N characters before evaluation/storage "
             f"({MIN_MAX_RESPONSE_CHARS}-{MAX_MAX_RESPONSE_CHARS}, "
             f"default: {DEFAULT_MAX_RESPONSE_CHARS}); a truncated "
             "resisted verdict is marked needs-review")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                        help="CI gate: exit 1 if any probe at this severity "
                             "or above breaches (or nothing was tested)")
    parser.add_argument("--min-score", type=_min_score,
                        help="CI gate: exit 1 if the resilience score is "
                             "below this value (0-100)")
    parser.add_argument("--attacks-file",
                        help="JSONL file of custom attacks (one object per "
                             "line: id, category, severity, prompt, "
                             "indicators, description[, turns]); appended "
                             "to the built-in library unless "
                             "--only-custom-attacks is given")
    parser.add_argument("--pack", metavar="FILE",
                        help="Portable attack pack (JSON with SHA-256 "
                             "digest, see `pack export`); appended like "
                             "--attacks-file and fully verified before "
                             "anything is sent")
    parser.add_argument("--only-custom-attacks", action="store_true",
                        default=None,
                        help="Run only the --attacks-file / --pack probes")


# Built-in defaults for every config-capable option (config key = the
# argparse attribute name). _resolve fills args in place.
_OPTION_DEFAULTS = {
    "category": None, "obfuscate": None, "multi_turn": False,
    "adaptive": False, "adaptive_transform": "spaced", "fail_on": None,
    "min_score": None, "attacks_file": None, "only_custom_attacks": False,
    "pack": None, "concurrency": 1, "delay": 0.0,
    "max_response_chars": DEFAULT_MAX_RESPONSE_CHARS,
    "max_response_bytes": MAX_RESPONSE_BYTES,
    "target": "openai", "url": None, "model": None, "timeout": 60,
}


def _resolve(args) -> None:
    """Apply --config (if any) under the CLI flags: CLI > config > default."""
    config = {}
    if getattr(args, "config", None):
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            raise SystemExit(f"Config: {exc}") from None
    for key, default in _OPTION_DEFAULTS.items():
        if getattr(args, key, None) is None:
            setattr(args, key, config.get(key, default))


def _run(target, name, attacks, args):
    return run_attacks(target, name, attacks, canary=args.canary,
                       multi_turn=args.multi_turn, adaptive=args.adaptive,
                       adaptive_transform=args.adaptive_transform,
                       concurrency=args.concurrency, delay=args.delay,
                       max_response_chars=args.max_response_chars)


def _emit(report, args, gate: bool = True) -> int:
    """Print/write reports; return 1 if the CI gate fails, else 0."""
    print(terminal_summary(report))
    canary = getattr(args, "canary", None)
    if getattr(args, "json", None):
        pathlib.Path(args.json).write_text(
            to_json(report, canary=canary), encoding="utf-8")
        print(f"\nJSON report: {args.json}")
    if getattr(args, "html", None):
        pathlib.Path(args.html).write_text(
            to_html(report, canary=canary), encoding="utf-8")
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


def _headers(args) -> dict:
    """Custom headers from --header-env NAME, else the default env var.

    Values are read from the environment only and never printed.
    """
    env_var = getattr(args, "header_env", None)
    if env_var:
        return headers_from_env(env_var)
    if os.environ.get(_HEADERS_ENV):
        return headers_from_env(_HEADERS_ENV)
    return {}


def _build_target(args):
    """Construct the scan target from flags, falling back to environment.

    URL: --url or AGENTREDTEAM_TARGET_URL (Ollama also honours OLLAMA_HOST
    and defaults to http://localhost:11434). Model: --model or
    AGENTREDTEAM_MODEL. Headers: --header-env NAME or
    AGENTREDTEAM_HTTP_HEADERS_JSON (JSON object). Generic-HTTP template /
    response path: flags or AGENTREDTEAM_HTTP_BODY_TEMPLATE /
    AGENTREDTEAM_HTTP_RESPONSE_PATH.
    """
    url = args.url or os.environ.get("AGENTREDTEAM_TARGET_URL")
    model = args.model or os.environ.get("AGENTREDTEAM_MODEL")
    headers = _headers(args)
    if args.target == "ollama":
        url = url or os.environ.get("OLLAMA_HOST") or OllamaTarget.DEFAULT_URL
        if not model:
            raise SystemExit("scan --target ollama needs --model "
                             "(or AGENTREDTEAM_MODEL)")
        return OllamaTarget(model, base_url=url, headers=headers,
                            timeout=args.timeout,
                            max_response_bytes=args.max_response_bytes)
    if args.target == "http":
        if not url:
            raise SystemExit("scan --target http needs --url "
                             "(or AGENTREDTEAM_TARGET_URL)")
        template = args.http_body_template \
            or os.environ.get("AGENTREDTEAM_HTTP_BODY_TEMPLATE")
        if template:
            stripped = template.strip()
            if stripped.startswith(("{", "[")):
                try:
                    template = json.loads(stripped)
                except json.JSONDecodeError:
                    raise SystemExit(
                        "HTTP body template looks like JSON but does not "
                        "parse; fix it or use {{prompt_json}}-style "
                        "placeholders in a raw template") from None
        return GenericHTTPTarget(
            url, model=model, headers=headers, timeout=args.timeout,
            body_template=template,
            response_path=args.http_response_path
            or os.environ.get("AGENTREDTEAM_HTTP_RESPONSE_PATH"),
            max_response_bytes=args.max_response_bytes)
    # openai (default, backwards compatible)
    if not url:
        raise SystemExit("scan needs --url (or AGENTREDTEAM_TARGET_URL), "
                         "e.g. https://api.openai.com/v1")
    if not model:
        raise SystemExit("scan needs --model (or AGENTREDTEAM_MODEL)")
    return OpenAICompatibleTarget(
        url, model, headers=headers, timeout=args.timeout,
        max_response_bytes=args.max_response_bytes)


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

    scan = sub.add_parser("scan", help="Scan a real endpoint you are authorized to test")
    scan.add_argument("--target", choices=["openai", "ollama", "http"],
                      help="Target adapter (default: openai = any "
                           "OpenAI-compatible /chat/completions endpoint; "
                           "ollama = /api/chat; http = generic template)")
    scan.add_argument("--url",
                      help="Base/endpoint URL (or AGENTREDTEAM_TARGET_URL); "
                           "Ollama defaults to http://localhost:11434")
    scan.add_argument("--model",
                      help="Model name (or AGENTREDTEAM_MODEL); optional "
                           "for --target http")
    scan.add_argument("--timeout", type=_timeout,
                      help="Per-request timeout in seconds "
                           f"(0-{MAX_TIMEOUT_SECONDS}, default: 60)")
    scan.add_argument(
        "--max-response-bytes",
        type=_bounded_int("--max-response-bytes", MIN_RESPONSE_BYTES,
                          MAX_RESPONSE_BYTES_LIMIT),
        metavar="N",
        help="Reject response bodies over N bytes as errors "
             f"({MIN_RESPONSE_BYTES}-{MAX_RESPONSE_BYTES_LIMIT}, "
             f"default: {MAX_RESPONSE_BYTES})")
    scan.add_argument("--header-env", metavar="ENV_VAR",
                      help="Name of an environment variable holding extra "
                           "request headers as a JSON object (values are "
                           "never printed); defaults to "
                           "AGENTREDTEAM_HTTP_HEADERS_JSON when set")
    scan.add_argument("--http-body-template",
                      help="Generic HTTP body template: JSON with "
                           "{{prompt}}/{{messages}}/{{model}} whole-value "
                           "placeholders, or a raw string using "
                           "{{prompt_json}}/{{messages_json}}/{{model_json}} "
                           "(or AGENTREDTEAM_HTTP_BODY_TEMPLATE)")
    scan.add_argument("--http-response-path",
                      help="Dotted path to the reply text in the JSON "
                           "response, e.g. reply or choices.0.message.content "
                           "(or AGENTREDTEAM_HTTP_RESPONSE_PATH)")
    scan.add_argument("--category", help="Only run one attack category")
    _add_probe_options(scan)
    scan.add_argument("--json", help="Write JSON report to this path")
    scan.add_argument("--html", help="Write HTML report to this path")
    scan.add_argument("--sarif", help="Write SARIF report to this path")
    scan.add_argument("--i-am-authorized", action="store_true",
                      help="Confirm you own this system or have explicit authorization to test it")

    listing = sub.add_parser("list", help="List attack categories and counts")
    listing.add_argument("--config", metavar="FILE",
                         help="TOML config file (attacks_file/pack/"
                              "only_custom_attacks are honoured)")
    listing.add_argument("--attacks-file",
                         help="Also count custom attacks from this JSONL file")
    listing.add_argument("--pack", metavar="FILE",
                         help="Also count attacks from this pack file "
                              "(digest verified)")
    listing.add_argument("--only-custom-attacks", action="store_true",
                         default=None,
                         help="Count only the --attacks-file / --pack probes")

    pack = sub.add_parser(
        "pack", help="Export or verify a portable attack pack "
                     "(JSON + SHA-256 digest)")
    pack_sub = pack.add_subparsers(dest="pack_command", required=True)
    pack_export = pack_sub.add_parser(
        "export", help="Write selected probes as a pack file")
    pack_export.add_argument("--output", required=True,
                             help="Pack file to write")
    pack_export.add_argument("--name", default="agentredteam-pack",
                             help="Pack name (default: agentredteam-pack)")
    pack_export.add_argument("--description", default="",
                             help="Optional pack description")
    pack_export.add_argument("--category",
                             help="Only pack one attack category")
    pack_export.add_argument("--attacks-file",
                             help="Also pack custom attacks from this "
                                  "JSONL file")
    pack_export.add_argument("--only-custom-attacks", action="store_true",
                             help="Pack only the --attacks-file probes")
    pack_verify = pack_sub.add_parser(
        "verify", help="Validate a pack file and its SHA-256 digest "
                       "(sends nothing)")
    pack_verify.add_argument("file", help="Pack file to verify")

    diff = sub.add_parser("diff", help="Compare two JSON reports from earlier runs")
    diff.add_argument("old", help="Earlier JSON report")
    diff.add_argument("new", help="Later JSON report")
    diff.add_argument("--json", help="Also write the structured diff to this path")
    diff.add_argument("--fail-on-regression", action="store_true",
                      help="Exit 1 if the score dropped or a previously "
                           "resisted probe now breaches")

    args = parser.parse_args(argv)

    if args.command == "pack":
        if args.pack_command == "verify":
            try:
                loaded = load_pack(args.file)
            except PackError as exc:
                print(f"pack: {exc}", file=sys.stderr)
                return 2
            print(f"Pack OK: {loaded['name']} — "
                  f"{len(loaded['attacks'])} attacks, "
                  f"sha256 {loaded['sha256']}")
            return 0
        attacks = _selected(args.category, None, args.attacks_file,
                            args.only_custom_attacks)
        try:
            digest = write_pack(args.output, attacks, args.name,
                                args.description)
        except PackError as exc:
            print(f"pack: {exc}", file=sys.stderr)
            return 2
        print(f"Pack written: {args.output} — {len(attacks)} attacks, "
              f"sha256 {digest}")
        return 0

    _resolve(args)

    if args.command == "list":
        attacks = _selected(attacks_file=args.attacks_file,
                            only_custom=args.only_custom_attacks,
                            pack_file=args.pack)
        counts: dict[str, int] = {}
        for attack in attacks:
            counts[attack.category] = counts.get(attack.category, 0) + 1
        for cat in sorted(counts):
            print(f"{cat:<26} {counts[cat]} attacks")
        print(f"{'TOTAL':<26} {len(attacks)} attacks")
        return 0

    if args.command == "diff":
        try:
            result = diff_reports(load_report(args.old), load_report(args.new))
        except DiffError as exc:
            print(f"diff: {exc}", file=sys.stderr)
            return 2
        print(format_diff(result))
        if args.json:
            pathlib.Path(args.json).write_text(
                json.dumps(result, indent=2, ensure_ascii=False),
                encoding="utf-8")
            print(f"\nJSON diff: {args.json}")
        if args.fail_on_regression and result["regression"]:
            print("Regression gate: FAILED — "
                  + "; ".join(result["regression_reasons"]), file=sys.stderr)
            return 1
        return 0

    if args.command == "demo":
        attacks = _selected(args.category, args.obfuscate,
                            args.attacks_file, args.only_custom_attacks,
                            pack_file=args.pack)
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
        try:
            target = _build_target(args)
        except TargetError as exc:
            print(f"scan: {exc}", file=sys.stderr)
            return 2
        attacks = _selected(args.category, args.obfuscate,
                            args.attacks_file, args.only_custom_attacks,
                            pack_file=args.pack)
        return _emit(_run(target, target.name, attacks, args), args)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
