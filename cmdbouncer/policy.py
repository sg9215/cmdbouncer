"""Policy loading, merging and linting for cmdbouncer.

The default policy ships as policy_default.json (stdlib json only, no YAML
dependency). A user policy may override:
- ``sets`` / ``paths``      -> merged key-wise; user lists REPLACE default lists
- ``rules``                 -> matched by id; listed fields are overridden
- ``regex_rules``           -> appended (subject to lint caps)
- ``verdict_overrides``     -> {rule_id: verdict} applied last

Security properties:
- Size and count caps; oversized/over-populated policies are rejected.
- User regex patterns are length-capped and lint-checked for the classic
  nested-quantifier catastrophic-backtracking shapes.
- A policy that fails lint raises PolicyError; the engine never runs on a
  policy it could not validate.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_POLICY_BYTES = 1_000_000
MAX_REGEX_RULES = 200
MAX_REGEX_PATTERN_CHARS = 500
MAX_LIST_ENTRIES = 2_000

VALID_VERDICTS = {"allow", "confirm", "unknown", "deny"}
RULE_FIELDS = {"id", "category", "verdict", "title", "explanation"}


class PolicyError(Exception):
    """The policy file or its contents are invalid."""


def default_policy_path() -> Path:
    return Path(__file__).resolve().parent / "policy_default.json"


def load_policy(path: Optional[str] = None) -> Dict[str, Any]:
    """Load the default policy, optionally deep-merged with a user policy."""
    base = _read_json(default_policy_path())
    _lint(base, is_default=True)
    if path is None:
        return base
    user = _read_json(Path(path))
    merged = _merge(base, user)
    _lint(merged, is_default=False)
    return merged


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        if path.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"policy file larger than {MAX_POLICY_BYTES} bytes")
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy is not valid JSON: {exc}") from exc
    except OSError as exc:
        raise PolicyError(f"cannot read policy: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("policy root must be a JSON object")
    return data


def _merge(base: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    merged = json.loads(json.dumps(base))  # deep copy
    for key in ("sets", "paths"):
        u = user.get(key)
        if u is None:
            continue
        if not isinstance(u, dict):
            raise PolicyError(f"{key} must be an object of lists")
        for sub, lst in u.items():
            if not isinstance(lst, list) or len(lst) > MAX_LIST_ENTRIES:
                raise PolicyError(f"{key}.{sub} must be a list of at most {MAX_LIST_ENTRIES} strings")
            if not all(isinstance(x, str) for x in lst):
                raise PolicyError(f"{key}.{sub} must contain only strings")
            merged[key][sub] = list(lst)
    if "rules" in user:
        overrides = user["rules"]
        if not isinstance(overrides, list):
            raise PolicyError("rules must be a list of rule objects")
        by_id = {r["id"]: r for r in merged["rules"]}
        for ov in overrides:
            if not isinstance(ov, dict) or "id" not in ov:
                raise PolicyError("every rule override needs an id")
            if ov["id"] not in by_id:
                raise PolicyError(f"rule override for unknown id {ov['id']!r}")
            for k, v in ov.items():
                if k not in RULE_FIELDS:
                    raise PolicyError(f"unknown rule field {k!r} in override")
                by_id[ov["id"]][k] = v
    if "regex_rules" in user:
        extra = user["regex_rules"]
        if not isinstance(extra, list):
            raise PolicyError("regex_rules must be a list")
        merged["regex_rules"] = merged["regex_rules"] + extra
    vo = user.get("verdict_overrides")
    if vo is not None:
        if not isinstance(vo, dict):
            raise PolicyError("verdict_overrides must be an object")
        merged["verdict_overrides"] = {**merged.get("verdict_overrides", {}), **vo}
    return merged


def _lint(policy: Dict[str, Any], is_default: bool) -> None:
    if not isinstance(policy.get("policy_version"), str):
        raise PolicyError("policy_version must be a string")
    if policy.get("verdicts") != ["allow", "confirm", "unknown", "deny"]:
        raise PolicyError("verdicts list must be exactly allow/confirm/unknown/deny")
    for key in ("sets", "paths"):
        if not isinstance(policy.get(key), dict):
            raise PolicyError(f"{key} section missing")
        for sub, lst in policy[key].items():
            if not isinstance(lst, list) or len(lst) > MAX_LIST_ENTRIES:
                raise PolicyError(f"{key}.{sub} must be a list of at most {MAX_LIST_ENTRIES} strings")
            if not all(isinstance(x, str) for x in lst):
                raise PolicyError(f"{key}.{sub} must contain only strings")

    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules:
        raise PolicyError("rules must be a non-empty list")
    if len(rules) > 500:
        raise PolicyError(f"too many rules ({len(rules)} > 500)")
    seen: set = set()
    for r in rules:
        if not isinstance(r, dict):
            raise PolicyError("each rule must be an object")
        rid = r.get("id")
        if not isinstance(rid, str) or not rid.startswith("SF-"):
            raise PolicyError(f"rule id must be a string starting with SF-: {rid!r}")
        if rid in seen:
            raise PolicyError(f"duplicate rule id {rid!r}")
        seen.add(rid)
        if r.get("verdict") not in VALID_VERDICTS:
            raise PolicyError(f"rule {rid} has invalid verdict {r.get('verdict')!r}")
        if not isinstance(r.get("category"), str) or not isinstance(r.get("explanation"), str):
            raise PolicyError(f"rule {rid} needs category and explanation strings")
        unknown = set(r.keys()) - RULE_FIELDS
        if unknown:
            raise PolicyError(f"rule {rid} has unknown fields {sorted(unknown)}")

    regex_rules = policy.get("regex_rules", [])
    if not isinstance(regex_rules, list):
        raise PolicyError("regex_rules must be a list")
    if len(regex_rules) > MAX_REGEX_RULES:
        raise PolicyError(f"too many regex rules ({len(regex_rules)} > {MAX_REGEX_RULES})")
    for r in regex_rules:
        rid = r.get("id")
        if not isinstance(rid, str) or not rid.startswith("SF-"):
            raise PolicyError(f"regex rule id invalid: {rid!r}")
        if rid in seen:
            raise PolicyError(f"duplicate rule id {rid!r}")
        seen.add(rid)
        if r.get("verdict") not in VALID_VERDICTS:
            raise PolicyError(f"regex rule {rid} has invalid verdict")
        pat = r.get("pattern")
        if not isinstance(pat, str):
            raise PolicyError(f"regex rule {rid} pattern must be a string")
        if len(pat) > MAX_REGEX_PATTERN_CHARS:
            raise PolicyError(f"regex rule {rid} pattern exceeds {MAX_REGEX_PATTERN_CHARS} chars")
        if _suspicious_regex(pat):
            raise PolicyError(
                f"regex rule {rid} contains a nested-quantifier shape that can "
                "catastrophically backtrack; rewrite it with bounded repeats")
        try:
            re.compile(pat)
        except re.error as exc:
            raise PolicyError(f"regex rule {rid} does not compile: {exc}")

    vo = policy.get("verdict_overrides", {})
    if not isinstance(vo, dict):
        raise PolicyError("verdict_overrides must be an object")
    for rid, verdict in vo.items():
        if rid not in seen:
            raise PolicyError(f"verdict_overrides references unknown rule {rid!r}")
        if verdict not in VALID_VERDICTS:
            raise PolicyError(f"verdict_overrides[{rid}] has invalid verdict {verdict!r}")


def _suspicious_regex(pattern: str) -> bool:
    """Cheap conservative check for catastrophic-backtracking shapes."""
    p = pattern
    # reject the classic (X*)* / (X+)+ / (X+)* families
    for q1 in ("*", "+"):
        for q2 in ("*", "+"):
            for open_idx in range(len(p) - 1):
                if p[open_idx] == "(":
                    depth = 1
                    j = open_idx + 1
                    while j < len(p) and depth:
                        if p[j] == "(":
                            depth += 1
                        elif p[j] == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                    if depth == 0 and j + 1 < len(p):
                        inner = p[open_idx + 1:j]
                        if p[j + 1] in "*+" and (q1 in inner or _ends_with_quant(inner)):
                            return True
    return False


def _ends_with_quant(s: str) -> bool:
    return bool(s) and s[-1] in "*+}"


def policy_stats(policy: Dict[str, Any]) -> Dict[str, int]:
    return {
        "rules": len(policy["rules"]),
        "regex_rules": len(policy.get("regex_rules", [])),
        "total_rules": len(policy["rules"]) + len(policy.get("regex_rules", [])),
        "categories": len({r["category"] for r in policy["rules"]}),
    }
