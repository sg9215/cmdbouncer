"""Receipt rendering for cmdbouncer.

Turns engine receipts into (a) JSON (already produced by the engine) and
(b) an aligned human-readable verdict sheet.

Secret hygiene: the human renderer redacts high-entropy, token-like
substrings from command text and evidence so receipts are safe to paste
into tickets or issues. Redaction is cosmetic; the JSON receipt contains
the same redaction for the ``text`` fields, evidence strings stay as the
detectors emitted them (bounded spans), so callers who must keep secrets
out of storage should prefer ``render_human`` or apply their own redaction.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from cmdbouncer._version import __version__

VERDICT_ORDER = ["allow", "confirm", "unknown", "deny"]
EXIT_CODES = {"allow": 0, "confirm": 1, "unknown": 2, "deny": 3}

# long token-like runs: hex, base64, JWT-ish, aws-style
_REDACT_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:"
    r"[A-Za-z0-9+/_=-]{40,}"          # base64-ish blobs
    r"|[0-9a-fA-F]{32,}"              # hex blobs
    r"|gh[pousr]_[A-Za-z0-9]{10,}"    # GitHub tokens
    r"|AKIA[0-9A-Z]{10,}"             # AWS key ids
    r"|sk-[A-Za-z0-9_-]{10,}"         # API-key style
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"  # JWT
    r")"
    r"(?![A-Za-z0-9_])")

_MAX_TEXT = 200


def redact(text: str, limit: int = _MAX_TEXT) -> str:
    """Redact token-like substrings and cap length for human receipts."""
    out = _REDACT_RE.sub("[REDACTED]", text)
    if len(out) > limit:
        out = out[:limit - 1] + "…"
    return out


def _render_command_body(lines: list, receipt: dict, indent: str) -> None:
    """Render one command receipt's segments/batch hits into lines."""
    for seg in receipt.get("segments", []):
        lines.append(f"{indent}")
        prefix = f"{indent} [{seg['index']}] "
        text = redact(seg.get("text", ""), 160)
        pipe = " <-pipe " if seg.get("piped_from_previous") else ""
        lines.append(f"{prefix}{pipe}{text}")
        for h in seg.get("hits", []):
            mark = {"deny": "✗ DENY", "confirm": "? CONFIRM",
                    "unknown": "! UNKNOWN", "allow": "  ALLOW"}[h["verdict"]]
            lines.append(f"{indent}      {mark}  {h['rule_id']} ({h['category']})")
            ev = redact(h.get("evidence", ""), 90)
            if ev:
                lines.append(f"{indent}            evidence: {ev}")
            if h.get("note"):
                lines.append(f"{indent}            note: {redact(h['note'], 100)}")
            lines.append(f"{indent}            {redact(h.get('explanation', ''), 150)}")
        if seg.get("backgrounded"):
            lines.append(f"{indent}      · backgrounded (&)")

    for h in receipt.get("batch_hits", []):
        mark = {"deny": "✗ DENY", "confirm": "? CONFIRM",
                "unknown": "! UNKNOWN", "allow": "  ALLOW"}[h["verdict"]]
        lines.append(f"{indent}")
        lines.append(f"{indent}  [chain] {mark}  {h['rule_id']} ({h['category']})")
        lines.append(f"{indent}          evidence: {redact(h.get('evidence', ''), 90)}")
        if h.get("note"):
            lines.append(f"{indent}          note: {redact(h['note'], 100)}")
        lines.append(f"{indent}          {redact(h.get('explanation', ''), 150)}")

    for note in receipt.get("notes", []):
        lines.append(f"{indent}  · {redact(note, 120)}")


def render_human(receipt: Dict[str, Any]) -> str:
    """Render a receipt dict as an aligned verdict sheet."""
    lines: List[str] = []
    width = 72
    verdict = receipt.get("verdict", "unknown").upper()

    lines.append("┌" + "─" * (width - 2) + "┐")
    title = f" cmdbouncer verdict: {verdict}"
    lines.append("│" + title.ljust(width - 2) + "│")
    if receipt["input"].get("kind") == "plan":
        sub = (f" plan: {receipt.get('command_count', 0)} command(s), "
               f"exit {receipt.get('exit_code')}")
    else:
        sub = f" command audit, exit {receipt.get('exit_code')}"
    lines.append("│" + sub.ljust(width - 2) + "│")
    lines.append("│" + f" policy {receipt['policy']['version']}  ·  "
                 f"{receipt['policy']['total_rules']} rules".ljust(width - 2) + "│")
    lines.append("└" + "─" * (width - 2) + "┘")

    parse_failure = receipt.get("parse_failure")
    if parse_failure:
        lines.append("")
        lines.append(f"  ! could not analyze safely ({parse_failure['kind']}): "
                     f"{parse_failure['reason']}")
        lines.append("    verdict UNKNOWN — treat as requiring manual review.")

    if receipt["input"].get("kind") == "plan":
        for k, cmd_receipt in enumerate(receipt.get("commands", []), 1):
            lines.append("")
            lines.append(f"  ── command {k}: "
                         f"verdict {cmd_receipt.get('verdict', '?').upper()}")
            _render_command_body(lines, cmd_receipt, indent="      ")
    else:
        _render_command_body(lines, receipt, indent="")

    if verdict in ("CONFIRM", "UNKNOWN", "DENY"):
        lines.append("")
        lines.append("  Residual risk (always true):")
        for r in receipt.get("residual_risk", []):
            lines.append(f"  - {redact(r, 120)}")

    lines.append("")
    lines.append("  Advisor only: nothing was executed; the host harness must enforce.")
    return "\n".join(lines)


def receipt_to_json(receipt: Dict[str, Any], indent: int = 2) -> str:
    """Serialize a receipt to a compact, stable JSON string with redaction
    applied to user-visible text fields."""
    return json.dumps(_redact_receipt(receipt), indent=indent,
                      ensure_ascii=False, sort_keys=False)


def _redact_receipt(receipt: Dict[str, Any]) -> Dict[str, Any]:
    import copy
    out = copy.deepcopy(receipt)

    def clean(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: clean(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [clean(v) for v in obj]
        if isinstance(obj, str):
            return _REDACT_RE.sub("[REDACTED]", obj)
        return obj

    return clean(out)
