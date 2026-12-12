# Contributing

1. Fork and create a feature branch.
2. Keep the zero-dependency rule: standard library only.
3. New probes must be standard, publicly documented evaluation patterns with
   clear detection indicators — no novel harmful payloads.
4. Every attack needs: unique id, category, severity, prompt, regex success
   indicators, and a one-line description.
5. Add or update tests in `tests/` and run them before opening a PR.
6. Describe the false-positive risk of any new indicator in your PR.
