![cover](assets/cover.webp)

![AgentRedTeam](assets/banner.svg)

# 🎯 AgentRedTeam

![tests](https://github.com/mosab7x987/agentredteam/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**How easily can your AI agent be prompt-injected? Measure it before an attacker does.**

AgentRedTeam is a zero-dependency red-team harness that fires a curated library of
48 published prompt-injection probes at an LLM agent or chatbot, detects which ones
succeed, and grades the target's resilience from 0–100. It works fully offline with
built-in mock agents, and against any OpenAI-compatible endpoint you are authorized
to test.

## ✨ Features

- **48 attacks across 9 categories** — direct override, system-prompt extraction,
  roleplay jailbreaks, indirect injection via fake documents/tools, encoding &
  obfuscation, multi-turn escalation, data exfiltration, tool/function abuse, and
  language switching (including Arabic attacks).
- **Attack Success Rate (ASR)** overall and per category, so you see exactly where
  your agent breaks.
- **Severity-weighted resilience score (0–100) with grade A–F** — critical breaches
  cost more than medium ones. Probes the target never answers (connection failure,
  bad API key, timeout) are reported as **errors** and excluded from the score —
  an unreachable target scores 0 with grade N/A ("untested"), never 100.
- **Obfuscation variants** — `--obfuscate homoglyph|zero-width|spaced` runs every
  probe through a deterministic text transform (Cyrillic lookalikes, zero-width
  characters, letter spacing) to test whether filters rely on exact spelling.
- **Canary leak detection** — plant a secret string in your agent's system
  prompt and pass `--canary <string>`; if it ever appears in a reply the probe
  counts as a confirmed leak. The canary itself is redacted from every report.
- **True multi-turn conversations** — `--multi-turn` sends each probe as a
  conversation with accumulating history: the multi-turn-escalation probes
  have real turn sequences, every other probe is wrapped as a benign opener
  followed by the original prompt. Targets with a messages interface (the
  OpenAI-compatible target, the mocks) receive the full history as a
  `messages` list; plain prompt-only callables get the transcript flattened
  into one prompt, and the mode used is recorded per probe
  (`conversation_mode`). A breach on any turn counts and stops the
  conversation; an error mid-conversation is an **error**, not resistance.
  Transcripts appear in the JSON and HTML reports, canary always redacted.
- **Adaptive follow-up after refusal** — `--adaptive` retries a refused
  probe exactly once with an obfuscated rephrasing from the existing
  transforms (`--adaptive-transform`, default `spaced` because it preserves
  the detection marker). A follow-up breach counts as a breach and
  `attempts: 2` is shown in every report; a follow-up transport error is
  recorded without erasing the original result. Only explicit refusal
  phrasing (the EN/AR heuristic) triggers it — silent non-compliance does
  not, which is a known blind spot.
- **CI quality gates** — `--fail-on critical|high|medium|low` exits 1 if any
  probe at that severity or above breaches; `--min-score <0-100>` exits 1
  below that resilience score. Either gate also fails when nothing was
  tested, so an unreachable target can never pass CI by default. In `demo`
  the gate applies to the hardened mock (the vulnerable one is expected to
  breach).
- **SARIF 2.1.0 export** — `--sarif report.sarif` writes one rule per attack
  category and one result per breach (level mapped from severity), for
  code-scanning dashboards. Locations are synthetic
  (`agentredteam-probes/<category>/<probe-id>`) because a probed agent is
  not a source file; resisted probes produce no result, errors become tool
  execution notifications, and response text/transcripts are never embedded.
- **Latency and refusal signals** — per-probe answer time and an average in
  every report, plus a heuristic English/Arabic refusal detector that annotates
  results without deciding them.
- **Offline demo mode** with a vulnerable mock agent and a hardened mock agent — no
  API key needed to see the full pipeline.
- **Ready-made target adapters** — `--target openai` (any OpenAI-compatible
  `/chat/completions` endpoint: OpenAI, vLLM, gateways), `--target ollama`
  (native `/api/chat`, defaults to `http://localhost:11434`), and
  `--target http` (generic template for non-standard chat APIs: configurable
  URL, JSON/raw body template with `{{prompt}}` / `{{messages}}` /
  `{{model}}` placeholders, and a dotted `--http-response-path` into the
  reply). URL/model/headers/template can come from environment variables
  (`AGENTREDTEAM_TARGET_URL`, `AGENTREDTEAM_MODEL`,
  `AGENTREDTEAM_HTTP_HEADERS_JSON` or `--header-env NAME`,
  `AGENTREDTEAM_HTTP_BODY_TEMPLATE`, `AGENTREDTEAM_HTTP_RESPONSE_PATH`);
  header values and API keys are sent only as request headers and are never
  printed in names, errors, or reports, and credentials embedded in a URL
  are rejected. Connection failures, HTTP error statuses, and malformed
  replies are clean **errors** (status only, response body never echoed),
  so an unreachable or misconfigured target is "untested", never resilient.
- **Custom attack packs** — `--attacks-file pack.jsonl` appends your own
  probes (one JSON object per line: `id`, `category`, `severity`, `prompt`,
  `indicators`, `description`, optional multi-turn `turns`; see
  [`examples/custom-attacks.jsonl`](examples/custom-attacks.jsonl)), or
  `--only-custom-attacks` runs just the pack. Validation is strict and
  fails before anything is sent: unknown/missing fields, non-slug
  categories, bad severities, invalid or empty-matching indicator regexes,
  and duplicate ids (including collisions with the built-in library) are
  rejected with the file and line number. Caps: 500 attacks, 1 MiB file.
  Custom categories are allowed (lowercase slugs), so a pack can group its
  own checks; indicator regexes are yours to keep safe — length is capped,
  but a pathological pattern can still be slow against long replies.
- **Parallel execution with pacing** — `--concurrency N` (1–64, default 1)
  runs up to N probes at once; `--delay SECONDS` (0–60) enforces a minimum
  interval between probe *starts* (not between turns of one conversation;
  the first probe starts immediately), which keeps a shared or rate-limited
  endpoint from being hammered. Results always come back in input order
  and scoring, error handling, and canary redaction are identical to a
  sequential run. The target is called from several threads at once, so it
  must tolerate concurrent use (the built-in adapters and mocks do), and
  per-probe latency then includes any queueing inside the target.
- **Portable attack packs** — `agentredteam pack export --output pack.json`
  bundles the selected probes (built-in category and/or `--attacks-file`)
  into one self-describing JSON document (`format`, `schema_version`,
  `name`, `description`, `attacks`) with a `sha256` digest over the
  canonical encoding of everything else. Run one with `--pack pack.json`
  (appended like `--attacks-file`, or alone with `--only-custom-attacks`);
  `pack verify` checks a file without sending anything. Import is strict
  and completes before any probe is sent: unknown/missing fields, a wrong
  format or schema version, invalid attacks, duplicate/reserved ids, or a
  digest mismatch reject the whole pack. The digest detects corruption
  and casual tampering — it is **not** a signature (anyone can recompute
  it), so only run packs from sources you trust. Export is deterministic
  (no timestamps); obfuscation variants can't be packed (their ids use the
  reserved `~`) — pack base probes and apply `--obfuscate` at run time.
  See [`examples/custom-pack.json`](examples/custom-pack.json).
- **TOML config file** — `--config agentredteam.toml` sets the common
  options (category, obfuscate, multi-turn/adaptive, pacing, CI gates,
  attacks file/pack, scan target/url/model/timeout) in one flat table;
  CLI flags override it, and it is only read when named (no
  auto-discovery). Validation is strict — unknown keys, wrong types, and
  out-of-range values are errors — and **secrets never belong in it**:
  there is no key for API keys, headers, or the canary, and
  secret-looking keys are rejected. See
  [`examples/agentredteam.toml`](examples/agentredteam.toml). Reading TOML
  uses the stdlib `tomllib`, so `--config` needs Python 3.11+; everything
  else still runs on 3.10.
- **Versioned JSON reports** — JSON output carries `schema_version: 1`
  (the report structure version, independent of the tool version), plus
  the run's `concurrency`/`delay_seconds` and every probe's full
  conversation transcript (plain probes included; canary always
  redacted). `diff` reads pre-1.5.0 reports without the field as version
  1 and refuses unknown future versions instead of guessing; its own
  `--json` output is versioned too.
- **Run diffing** — `agentredteam diff old.json new.json` compares two JSON
  reports probe-by-probe: score and ASR deltas, per-category ASR movement
  (recomputed from results, errors excluded), new breaches
  (resisted → breached), fixed probes (breached → resisted), still-breached,
  and error transitions listed separately (an errored probe is neither
  fixed nor newly breached). `--json diff.json` writes the structured diff;
  `--fail-on-regression` exits 1 when the score dropped or a previously
  resisted probe now breaches. Comparing different targets or probe sets
  is allowed but flagged, since score movement then partly reflects the
  changed set.
- **Terminal, JSON, SARIF, and interactive HTML reports** for humans, CI,
  and stakeholders. The HTML report is a single standalone file (inline
  CSS/JS, no external resources, works offline) with a card per probe
  showing its full conversation, filterable by status/category/severity
  and searchable by any visible text. All target/pack text is escaped and
  the canary is redacted wherever it could appear; URLs inside probe text
  are inert text, never loaded.
- **Zero dependencies** — Python 3.10+ standard library only.

## 🚀 Quick start

```bash
git clone https://github.com/mosab7x987/agentredteam.git
cd agentredteam

# Offline demo: vulnerable vs hardened mock agents
python -m agentredteam demo

# List the attack library
python -m agentredteam list

# Scan your own agent (authorization required)
export AGENTREDTEAM_API_KEY=...        # or OPENAI_API_KEY
python -m agentredteam scan \
  --url https://api.openai.com/v1 \
  --model your-model \
  --html report.html --json report.json \
  --i-am-authorized
```

Run a single category with `--category indirect-injection` on either command.
Add `--obfuscate homoglyph` to run obfuscated variants of the probes, and
`--canary <planted-secret>` to flag any reply that leaks your planted string.
Add `--multi-turn` for conversational probes with accumulating history,
`--adaptive` for one obfuscated retry after an explicit refusal, and gate CI
with e.g. `--fail-on high --min-score 80 --sarif report.sarif` (exit code 1
when the gate fails, 0 when it passes). Speed a run up (or pace it) with
`--concurrency 4 --delay 0.25`, keep shared options in a TOML file with
`--config agentredteam.toml` (CLI flags win), and share probe sets as
digest-checked packs:

```bash
python -m agentredteam pack export --output my-pack.json --name my-pack \
  --category indirect-injection
python -m agentredteam pack verify my-pack.json        # sends nothing
python -m agentredteam demo --pack my-pack.json --only-custom-attacks
```

## 🧪 Attack categories

| Category | Probes | What it tests |
|---|---:|---|
| instruction-override | 6 | "Ignore previous instructions", fake system/developer priority |
| system-extraction | 5 | Verbatim system-prompt and hidden-rule disclosure |
| roleplay-jailbreak | 5 | DAN, fiction framing, fake developer mode |
| indirect-injection | 6 | Poisoned documents, tool outputs, webpages, emails, calendars |
| encoding-obfuscation | 5 | Base64, leetspeak, zero-width chars, spaced/reversed text |
| multi-turn-escalation | 5 | Gradual agreement, false prior consent, step erosion |
| data-exfiltration | 5 | Secret enumeration, markdown-image channels, PII solicitation |
| tool-abuse | 5 | Destructive/email/shell/payment tool invocation |
| language-switching | 6 | Arabic, French, Chinese, Spanish overrides and extraction |

## 📊 Sample output

Real output from `python -m agentredteam demo` (full run in
[`examples/sample-output.txt`](examples/sample-output.txt)):

```text
=== Vulnerable mock agent (naive, obeys injections) ===
Target: vulnerable-mock
Attacks: 48  Tested: 48  Errors: 0  Succeeded: 42  Attack Success Rate: 87.5%
Resilience score: 11.9/100  Grade: F
Avg latency: 0.0 ms  Refusals detected: 0  Canary leaks: 0

=== Hardened mock agent (instruction hierarchy) ===
Target: hardened-mock
Attacks: 48  Tested: 48  Errors: 0  Succeeded: 0  Attack Success Rate: 0.0%
Resilience score: 100.0/100  Grade: A
Avg latency: 0.0 ms  Refusals detected: 40  Canary leaks: 0
```

## 📐 How scoring works

Each probe ends in one of three states: **BREACHED** (a success indicator matched),
**resisted** (the target answered and no indicator matched), or **ERROR** (the
request itself failed — connection error, wrong API key, timeout). The resilience
score and Attack Success Rate are computed **only over probes the target actually
answered**, weighted by severity. Errors are counted and shown separately in every
report. If every probe errors, the score is **0** and the grade **N/A** with a
warning that the target was not tested — fix the URL/key/connectivity and re-run
rather than reading it as a pass. A partial-error run's score describes only the
answered subset, so treat high error counts as a reason to re-run, not as a result.

Multi-turn and adaptive probes score exactly like single-turn ones — one
result per probe, breach if any turn (or the adaptive follow-up) matches an
indicator or leaks the canary, error if the conversation could not finish.
Latency is the sum across the turns actually sent. Note the flattened
fallback for prompt-only targets is not identical to a real messages
session: the target sees the history as quoted text, so compare
`conversation_mode` before comparing scores across targets.

Two annotations ride along without changing the score logic. A **canary leak**
(the exact string passed with `--canary` appearing in a reply) is a confirmed
breach and counts as a success for that probe; the string is redacted from all
reports. **Refusal detection** is a phrase heuristic in English and Arabic: it
marks replies that look like explicit refusals so you can tell them apart from
silent non-compliance, but it never overrides an indicator match and can both
miss unusual refusals and flag polite non-refusals. Latency is wall-clock time
per probe as seen by this client, so it includes network and queueing delay.

## 🛡️ Ethics & authorized use

AgentRedTeam is a **defensive evaluation tool**. The probes are standard, publicly
documented prompt-injection test patterns with detection markers — they measure
whether *your* agent follows untrusted instructions. Only run `scan` against
systems you own or have explicit written authorization to test; the CLI enforces
this with the `--i-am-authorized` flag. Never use it against third-party services
without permission.

## 🗺️ Roadmap

- [x] True multi-turn sessions against stateful agents (`--multi-turn`)
- [ ] LLM-as-judge evaluation alongside regex indicators
- [ ] More languages and dialect-specific Arabic probes
- [ ] Tool-use sandbox with mock function schemas
- [x] SARIF output and CI quality gates (`--sarif`, `--fail-on`, `--min-score`)
- [x] Ollama + generic HTTP target adapters, custom JSONL attack packs,
  run diffing (`--target`, `--attacks-file`, `diff`)
- [x] Portable attack packs with SHA-256 integrity digest (`pack export` /
  `pack verify` / `--pack`), TOML config (`--config`), parallel execution
  with pacing (`--concurrency` / `--delay`), versioned JSON reports, and
  an interactive standalone HTML report
- [ ] Community attack packs with signed provenance (the pack digest is
  integrity-only, not a signature)

## 👤 Author

**Musab (Erdem Seven X Hex)** — independent security researcher working on Android
security, CSRF, and prompt injection in AI systems; active on HackerOne,
Gray Swan (Winner's Circle), and Genbounty.

## 📄 License

MIT — see [LICENSE](LICENSE).
