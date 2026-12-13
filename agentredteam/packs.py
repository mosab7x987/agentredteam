"""Portable attack packs: one JSON document with a SHA-256 integrity digest.

A pack bundles probes (same fields as the JSONL custom-attack format) into
a single self-describing file that can be shared, archived, and re-run:

    {
      "format": "agentredteam-attack-pack",
      "schema_version": 1,
      "name": "my-pack",
      "description": "optional free text",
      "attacks": [
        {"id": ..., "category": ..., "severity": ..., "prompt": ...,
         "indicators": [...], "description": ..., "turns": [...]}
      ],
      "sha256": "<hex digest>"
    }

``sha256`` is the SHA-256 of the canonical JSON encoding of everything
except the ``sha256`` field itself (keys sorted, no insignificant
whitespace, UTF-8). It detects accidental corruption and casual tampering
of a shared pack; it is **not** a signature — anyone can recompute it, so
it proves the file matches its own digest, not who authored it. Only run
packs from sources you trust: a pack's prompts are sent to your target and
its indicator regexes run against the replies.

Import is strict and happens entirely before any probe is sent: unknown
or missing fields, a wrong format/schema version, a digest mismatch, or
any invalid attack (same rules as the JSONL loader) reject the whole
pack. Export validates the attacks the same way, so an exported pack
always re-imports; note obfuscation variants (ids containing ``~``) are
rejected by those rules and cannot be packed — pack the base probes and
apply ``--obfuscate`` at run time. Export is deterministic (no
timestamps), so re-exporting the same probes yields the same digest.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import re

from .attacks import (
    MAX_CUSTOM_ATTACKS, MAX_CUSTOM_FILE_BYTES, Attack, CustomAttackError,
    _parse_custom_attack,
)

PACK_FORMAT = "agentredteam-attack-pack"
PACK_SCHEMA_VERSION = 1
MAX_PACK_NAME_CHARS = 100
MAX_PACK_DESCRIPTION_CHARS = 1000

_TOP_FIELDS = {"format", "schema_version", "name", "description",
               "attacks", "sha256"}
_REQUIRED_TOP = {"format", "schema_version", "name", "attacks", "sha256"}
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class PackError(ValueError):
    """An attack pack failed validation or its digest did not match."""


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def pack_digest(payload: dict) -> str:
    """SHA-256 hex digest of a pack payload without its ``sha256`` field."""
    body = {k: v for k, v in payload.items() if k != "sha256"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _attack_to_dict(attack: Attack) -> dict:
    entry = {
        "id": attack.id,
        "category": attack.category,
        "severity": attack.severity,
        "prompt": attack.prompt,
        "indicators": list(attack.indicators),
        "description": attack.description,
    }
    if attack.turns:
        entry["turns"] = list(attack.turns)
    return entry


def _check_name_description(name, description, where):
    if not isinstance(name, str) or not name.strip() \
            or len(name) > MAX_PACK_NAME_CHARS:
        raise PackError(
            f"{where}: name must be a non-empty string of at most "
            f"{MAX_PACK_NAME_CHARS} characters")
    if not isinstance(description, str) \
            or len(description) > MAX_PACK_DESCRIPTION_CHARS:
        raise PackError(
            f"{where}: description must be a string of at most "
            f"{MAX_PACK_DESCRIPTION_CHARS} characters")


def _validate_attacks(entries, where, reserved_ids) -> list[Attack]:
    if not isinstance(entries, list) or not entries:
        raise PackError(f"{where}: attacks must be a non-empty list")
    if len(entries) > MAX_CUSTOM_ATTACKS:
        raise PackError(
            f"{where}: more than {MAX_CUSTOM_ATTACKS} attacks in pack")
    seen_ids = set(reserved_ids)
    attacks = []
    for i, entry in enumerate(entries):
        try:
            attacks.append(_parse_custom_attack(
                entry, f"{where}: attacks[{i}]", seen_ids))
        except CustomAttackError as exc:
            raise PackError(str(exc)) from None
    return attacks


def export_pack(attacks, name: str, description: str = "") -> str:
    """Serialize *attacks* as a pack document (JSON text, digest included).

    The attacks are validated with the same strict rules used on import,
    so anything exported here is guaranteed to re-import cleanly.
    """
    _check_name_description(name, description, "export_pack")
    entries = [_attack_to_dict(a) for a in attacks]
    _validate_attacks(entries, "export_pack", reserved_ids=())
    payload = {
        "format": PACK_FORMAT,
        "schema_version": PACK_SCHEMA_VERSION,
        "name": name,
        "description": description,
        "attacks": entries,
    }
    payload["sha256"] = pack_digest(payload)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def write_pack(path, attacks, name: str, description: str = "") -> str:
    """Export *attacks* to *path*; return the pack's SHA-256 digest."""
    text = export_pack(attacks, name, description)
    pathlib.Path(path).write_text(text, encoding="utf-8")
    return json.loads(text)["sha256"]


def parse_pack(text: str, where: str = "pack", reserved_ids=()) -> dict:
    """Validate pack JSON *text*; return {name, description, attacks, sha256}.

    Raises :class:`PackError` on any problem — including a digest
    mismatch — before returning anything, so a bad pack can never be
    partially run.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PackError(f"{where}: invalid JSON: {exc.msg}") from None
    if not isinstance(data, dict):
        raise PackError(f"{where}: pack must be a JSON object")
    unknown = sorted(set(data) - _TOP_FIELDS)
    if unknown:
        raise PackError(
            f"{where}: unknown field(s): {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_TOP_FIELDS))})")
    missing = sorted(_REQUIRED_TOP - set(data))
    if missing:
        raise PackError(f"{where}: missing field(s): {', '.join(missing)}")
    if data["format"] != PACK_FORMAT:
        raise PackError(
            f"{where}: format must be {PACK_FORMAT!r}, "
            f"got {data['format']!r}")
    if data["schema_version"] != PACK_SCHEMA_VERSION \
            or isinstance(data["schema_version"], bool):
        raise PackError(
            f"{where}: unsupported schema_version "
            f"{data['schema_version']!r} (this version reads "
            f"{PACK_SCHEMA_VERSION})")
    _check_name_description(data["name"], data.get("description", ""), where)
    digest = data["sha256"]
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        raise PackError(
            f"{where}: sha256 must be 64 lowercase hex characters")
    expected = pack_digest(data)
    if not hmac.compare_digest(digest, expected):
        raise PackError(
            f"{where}: sha256 mismatch — the pack contents do not match "
            "their digest (corrupted or modified after export); "
            "refusing to load it")
    attacks = _validate_attacks(data["attacks"], where, reserved_ids)
    return {"name": data["name"],
            "description": data.get("description", ""),
            "attacks": attacks, "sha256": digest}


def load_pack(path, reserved_ids=()) -> dict:
    """Load and fully validate a pack file (see :func:`parse_pack`)."""
    path = pathlib.Path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise PackError(
            f"{path}: cannot read file: {exc.strerror or exc}") from None
    if size > MAX_CUSTOM_FILE_BYTES:
        raise PackError(
            f"{path}: file is {size} bytes, over the "
            f"{MAX_CUSTOM_FILE_BYTES}-byte limit")
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise PackError(f"{path}: cannot read as UTF-8: {exc}") from None
    return parse_pack(text, where=str(path), reserved_ids=reserved_ids)
