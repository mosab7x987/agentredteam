"""Optional TOML config file for common run options (``--config``).

One flat table of keys mirroring the CLI flags, e.g.::

    # agentredteam.toml
    category = "indirect-injection"
    multi_turn = true
    concurrency = 4
    delay = 0.5
    fail_on = "high"
    min_score = 80

Precedence is CLI flag > config file > built-in default, and the file is
only read when ``--config`` names it (no auto-discovery, so a run never
silently picks up settings from the working directory). Validation is
strict: unknown keys, wrong types, and out-of-range values are errors,
not guesses. **Secrets never belong in this file** — there is no key for
API keys, headers, or the canary, and secret-looking keys are rejected
with a pointer to the environment variables / flags that carry them.
Scan-only keys (``target``, ``url``, ``model``, ``timeout``,
``max_response_bytes``) may live in
a shared file; ``demo`` simply ignores them.

Reading TOML uses the standard-library ``tomllib`` (Python 3.11+). On
Python 3.10 the rest of the tool works as before, but ``--config``
reports that it needs 3.11+.
"""
from __future__ import annotations

import math
import pathlib

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

from .attacks import TRANSFORMS
from .runner import (
    MAX_CONCURRENCY, MAX_DELAY_SECONDS, MAX_MAX_RESPONSE_CHARS,
    MIN_MAX_RESPONSE_CHARS,
)
from .targets import (
    MAX_RESPONSE_BYTES_LIMIT, MAX_TIMEOUT_SECONDS, MIN_RESPONSE_BYTES,
)

# key -> kind; kinds are validated in _validate_value.
CONFIG_KEYS = {
    "category": "string",
    "obfuscate": "transform",
    "multi_turn": "bool",
    "adaptive": "bool",
    "adaptive_transform": "transform",
    "fail_on": "severity",
    "min_score": "score",
    "attacks_file": "string",
    "only_custom_attacks": "bool",
    "pack": "string",
    "concurrency": "concurrency",
    "delay": "delay",
    "max_response_chars": "max_response_chars",
    "max_response_bytes": "max_response_bytes",
    "target": "target",
    "url": "string",
    "model": "string",
    "timeout": "timeout",
}

_SECRET_KEYS = {
    "canary", "api_key", "apikey", "key", "token", "access_token",
    "password", "secret", "authorization", "headers", "header",
    "header_env", "i_am_authorized",
}
_SEVERITIES = ("critical", "high", "medium", "low")
_TARGETS = ("openai", "ollama", "http")


class ConfigError(ValueError):
    """A config file could not be read or failed validation."""


def _validate_value(key, value, where):
    kind = CONFIG_KEYS[key]
    at = f"{where}: {key}"
    if kind == "bool":
        if not isinstance(value, bool):
            raise ConfigError(f"{at} must be true or false")
        return value
    if kind == "string":
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"{at} must be a non-empty string")
        return value
    if kind == "transform":
        if value not in TRANSFORMS:
            raise ConfigError(
                f"{at} must be one of: {', '.join(sorted(TRANSFORMS))}")
        return value
    if kind == "severity":
        if value not in _SEVERITIES:
            raise ConfigError(
                f"{at} must be one of: {', '.join(_SEVERITIES)}")
        return value
    if kind == "target":
        if value not in _TARGETS:
            raise ConfigError(f"{at} must be one of: {', '.join(_TARGETS)}")
        return value
    if kind in ("max_response_chars", "max_response_bytes"):
        lo, hi = ((MIN_MAX_RESPONSE_CHARS, MAX_MAX_RESPONSE_CHARS)
                  if kind == "max_response_chars"
                  else (MIN_RESPONSE_BYTES, MAX_RESPONSE_BYTES_LIMIT))
        if isinstance(value, bool) or not isinstance(value, int) \
                or not lo <= value <= hi:
            raise ConfigError(
                f"{at} must be an integer in [{lo}, {hi}]")
        return value
    if kind == "concurrency":
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 1 <= value <= MAX_CONCURRENCY:
            raise ConfigError(
                f"{at} must be an integer in [1, {MAX_CONCURRENCY}]")
        return value
    # Remaining kinds are numeric; TOML ints are accepted where a float
    # makes sense, bools never are.
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value):
        raise ConfigError(f"{at} must be a number")
    if kind == "score":
        if not 0 <= value <= 100:
            raise ConfigError(f"{at} must be between 0 and 100")
        return float(value)
    if kind == "delay":
        if not 0 <= value <= MAX_DELAY_SECONDS:
            raise ConfigError(
                f"{at} must be between 0 and {MAX_DELAY_SECONDS:g} seconds")
        return float(value)
    if kind == "timeout":
        # Same bound the target adapters enforce, so a config that loads
        # cannot fail later at target construction.
        if not 0 < value <= MAX_TIMEOUT_SECONDS:
            raise ConfigError(
                f"{at} must be in (0, {MAX_TIMEOUT_SECONDS}] seconds")
        return float(value)
    raise AssertionError(kind)  # pragma: no cover


def load_config(path) -> dict:
    """Read and strictly validate a TOML config file.

    Returns a dict of option name -> validated value (only keys present
    in the file). Raises :class:`ConfigError` naming the file and key.
    """
    path = pathlib.Path(path)
    if tomllib is None:
        raise ConfigError(
            f"{path}: --config needs Python 3.11+ (stdlib tomllib); "
            "pass the options as CLI flags on Python 3.10")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(
            f"{path}: cannot read file: {exc.strerror or exc}") from None
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from None
    options = {}
    for key, value in data.items():
        if key in _SECRET_KEYS:
            raise ConfigError(
                f"{path}: {key!r} must not be stored in a config file; "
                "secrets and authorization stay in environment variables "
                "and CLI flags (see README)")
        if key not in CONFIG_KEYS:
            raise ConfigError(
                f"{path}: unknown key {key!r} "
                f"(allowed: {', '.join(sorted(CONFIG_KEYS))})")
        options[key] = _validate_value(key, value, str(path))
    return options
