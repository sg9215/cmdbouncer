"""Audit engine for cmdbouncer: tokenize, detect, aggregate, receipt.

The engine never executes or evaluates anything it audits. All verdicts
come from rule hits matched by structural detectors and bounded regexes.
Anything the engine cannot analyze safely becomes UNKNOWN (fail-safe) --
never a silent ALLOW.
"""

from __future__ import annotations

import hashlib
import posixpath
from typing import Any, Dict, List, Optional

from cmdbouncer._version import __version__
from cmdbouncer.detectors import (Context, Hit, MAX_NESTED_AUDIT,
                                  DETECTORS_PER_SEGMENT, detect_privilege,
                                  detect_download_execute, detect_exfil_batch,
                                  detect_pipe_to_shell,
                                  detect_var_indirection, detect_while_loop,
                                  detect_yes_pipe, effective_command,
                                  seg_argv)
from cmdbouncer.policy import load_policy, policy_stats
from cmdbouncer.tokenizer import (Chain, LimitExceeded, ParseError, Segment,
                                  Token, split_chain)

# strings inside interpreter code that hold runnable shell commands
_EMBEDDED_CMD_RE = None
import re as _re
_EMBEDDED_CMD_RE = _re.compile(
    r"os\.system\(\s*['\"]([^'\"]{1,500})['\"]|"
    r"os\.popen\(\s*['\"]([^'\"]{1,500})['\"]|"
    r"subprocess\.(?:run|call|check_output|check_call|Popen)\(\s*['\"]([^'\"]{1,500})['\"]|"
    r"exec\(\s*['\"]([^'\"]{1,500})['\"]")

VERDICT_ORDER = ["allow", "confirm", "unknown", "deny"]
EXIT_CODES = {"allow": 0, "confirm": 1, "unknown": 2, "deny": 3}

RESIDUAL_RISK = [
    "Static lexical analysis only: it cannot predict runtime values of "
    "variables, environment, aliases or shell options.",
    "cmdbouncer is an advisor, not an enforcer or sandbox. The host agent "
    "harness must enforce the verdict.",
    "Executables outside the known sets, shell built-ins the rubric does not "
    "cover, and files whose content is not in the command text are not judged.",
]


def _rank(verdict: str) -> int:
    return VERDICT_ORDER.index(verdict)


def _rule_meta(policy: dict, rule_id: str) -> dict:
    for r in policy.get("rules", []):
        if r["id"] == rule_id:
            return r
    for r in policy.get("regex_rules", []):
        if r["id"] == rule_id:
            return r
    return {"id": rule_id, "category": "unknown-rule", "verdict": "unknown",
            "title": rule_id, "explanation": "Rule not found in policy."}


def _verdict_for(policy: dict, rule_id: str) -> str:
    ov = policy.get("verdict_overrides", {})
    if rule_id in ov:
        return ov[rule_id]
    return _rule_meta(policy, rule_id).get("verdict", "unknown")


def _max_verdict(verdicts: List[str]) -> str:
    best = "allow"
    for v in verdicts:
        if _rank(v) > _rank(best):
            best = v
    return best


def _synthetic_segment(words: List[str], source: str) -> Segment:
    toks = [Token(raw=w, decoded=w, had_expansion=("$" in w or "`" in w))
            for w in words]
    seg = Segment(index=-1, text=source, tokens=toks)
    return seg


def _run_segment_detectors(seg: Segment, ctx: Context, hits: List[Hit],
                           depth: int) -> None:
    for det in DETECTORS_PER_SEGMENT:
        det(seg, ctx, hits)
    # recurse into privilege-stripped inner command
    inner_hits: List[Hit] = []
    inner = detect_privilege(seg, ctx, hits)  # records its own hit
    if inner and depth < MAX_NESTED_AUDIT:
        src = seg.text + " (inner)"
        inner_seg = _synthetic_segment(inner, src)
        _run_segment_detectors(inner_seg, ctx, inner_hits, depth + 1)
        hits.extend(inner_hits)


def _run_regex_rules(text: str, ctx: "Context") -> List[Hit]:
    hits: List[Hit] = []
    for rule in ctx.policy.get("regex_rules", []):
        try:
            m = _re.search(rule["pattern"], text)
        except Exception:
            continue
        if m:
            span = m.group(0)
            hits.append(Hit(rule["id"], span[:60]))
    return hits


class _ContextShim:
    """Minimal stand-in so raw-text scans can run before a Context exists."""
    def __init__(self, policy: dict):
        self.policy = policy


def _hit_dicts(hits: List[Hit], policy: dict) -> List[dict]:
    out = []
    seen = set()
    for h in hits:
        meta = _rule_meta(policy, h.rule_id)
        verdict = _verdict_for(policy, h.rule_id)
        key = (h.rule_id, h.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "rule_id": h.rule_id,
            "category": meta.get("category", "unknown"),
            "title": meta.get("title", h.rule_id),
            "verdict": verdict,
            "evidence": h.evidence,
            "note": h.note,
            "explanation": meta.get("explanation", ""),
        })
    return out


def _audit_chain(chain: Chain, policy: dict, ctx: Context, depth: int) -> dict:
    """Audit a parsed chain; returns the receipt body (segments, verdict...)."""
    segment_receipts: List[dict] = []
    all_hits: List[Hit] = []
    heredoc_receipts: List[dict] = []

    for seg in chain.segments:
        seg_hits: List[Hit] = []
        _run_segment_detectors(seg, ctx, seg_hits, depth)
        # nested audits: interpreter -c code / heredoc / here-string bodies
        eff_word, eff_argv = effective_command(seg, ctx)
        is_interpreter = eff_word in policy.get("sets", {}).get("interpreters", [])
        if is_interpreter and depth < MAX_NESTED_AUDIT:
            tail = eff_argv[1:]
            for i, a in enumerate(tail):
                if a in ("-c", "-e", "-r", "--eval", "--exec", "--command") and i + 1 < len(tail):
                    code = tail[i + 1]
                    if code:
                        nested = audit_command(code, policy=policy,
                                               root=ctx.root, depth=depth + 1)
                        for hh in nested.get("_flat_hits", []):
                            hh["note"] = (hh.get("note", "") +
                                          f" [inside {eff_word} {a}]").strip()
                            seg_hits.append(Hit(hh["rule_id"], hh["evidence"],
                                                hh["note"]))
                        # extract shell commands embedded in the code string
                        for m in _EMBEDDED_CMD_RE.finditer(code):
                            embedded = next(g for g in m.groups() if g)
                            try:
                                deeper = audit_command(embedded, policy=policy,
                                                       root=ctx.root,
                                                       depth=depth + 2)
                            except (ParseError, LimitExceeded):
                                continue
                            for hh in deeper.get("_flat_hits", []):
                                hh["note"] = (hh.get("note", "") +
                                              " [embedded in interpreter code]").strip()
                                seg_hits.append(Hit(hh["rule_id"], hh["evidence"],
                                                    hh["note"]))
            for hd in chain.heredocs:
                if hd.segment_index == seg.index and hd.body:
                    nested = _audit_nested_script(hd.body, policy, ctx, depth,
                                                  hd.marker)
                    seg_hits.extend(nested)
            for r in seg.redirects:
                if r.op == "<<<" and r.target:
                    nested = _audit_nested_script(r.target, policy, ctx, depth,
                                                  "here-string")
                    seg_hits.extend(nested)
        seg_hits.extend(_run_regex_rules(seg.text, ctx))
        all_hits.extend(seg_hits)
        seg_verdict = _max_verdict(
            [_verdict_for(policy, h.rule_id) for h in seg_hits]) if seg_hits else "allow"
        segment_receipts.append({
            "index": seg.index,
            "text": seg.text,
            "argv": eff_argv,
            "verdict": seg_verdict,
            "hits": _hit_dicts(seg_hits, policy),
            "piped_from_previous": seg.piped_from_previous,
            "backgrounded": seg.backgrounded,
            "joins_to_next": seg.joins_to_next,
        })

    # batch-level detectors
    batch_hits: List[Hit] = []
    detect_pipe_to_shell(chain, ctx, batch_hits)
    detect_download_execute(chain, ctx, batch_hits)
    detect_exfil_batch(chain, ctx, batch_hits)
    detect_yes_pipe(chain, ctx, batch_hits)
    detect_while_loop(chain, ctx, batch_hits)
    detect_var_indirection(chain, ctx, batch_hits)
    batch_hits.extend(_run_regex_rules(" \n ".join(s.text for s in chain.segments), ctx))

    # attribute batch hits to the whole command; keep them in the receipt
    verdicts = [s["verdict"] for s in segment_receipts]
    batch_dicts = _hit_dicts(batch_hits, policy)
    for bd in batch_dicts:
        verdicts.append(bd["verdict"])
    overall = _max_verdict(verdicts) if verdicts else "allow"

    return {
        "segments": segment_receipts,
        "heredocs": heredoc_receipts,
        "batch_hits": batch_dicts,
        "notes": list(ctx.batch_notes),
        "_flat_hits": [
            {"rule_id": h.rule_id, "evidence": h.evidence, "note": h.note}
            for h in all_hits + batch_hits
        ],
        "verdict": overall,
    }


def _audit_nested_script(body: str, policy: dict, ctx: Context,
                         depth: int, marker: str) -> List[Hit]:
    """Audit an embedded script (heredoc/here-string) as nested commands."""
    try:
        nested = audit_command(body, policy=policy, root=ctx.root,
                               depth=depth + 1)
    except (ParseError, LimitExceeded):
        return [Hit("SF-PARSE-002", marker,
                    f"embedded script {marker!r} could not be analyzed")]
    hits: List[Hit] = []
    for hh in nested.get("_flat_hits", []):
        hits.append(Hit(hh["rule_id"], hh["evidence"],
                        (hh.get("note", "") + f" [inside heredoc {marker!r}]").strip()))
    if nested["verdict"] == "unknown" and not hits:
        hits.append(Hit("SF-PARSE-002", marker,
                        f"embedded script {marker!r} yielded an UNKNOWN verdict"))
    return hits


def _parse_failure_receipt(text: str, policy: dict, reason: str,
                           kind: str) -> dict:
    return {
        "segments": [],
        "heredocs": [],
        "batch_hits": [],
        "notes": [reason],
        "_flat_hits": [],
        "verdict": "unknown",
        "exit_code": EXIT_CODES["unknown"],
        "parse_failure": {"kind": kind, "reason": reason},
        "residual_risk": RESIDUAL_RISK,
        "limitations": RESIDUAL_RISK[1],
    }


def audit_command(text: str, policy: Optional[dict] = None,
                  policy_path: Optional[str] = None,
                  root: Optional[str] = None, depth: int = 0) -> dict:
    """Audit one shell command string. Returns a receipt dict (JSON-ready)."""
    if policy is None:
        policy = load_policy(policy_path)
    stats = policy_stats(policy)
    receipt: Dict[str, Any] = {
        "schema": "cmdbouncer/audit-v1",
        "tool": f"cmdbouncer {__version__}",
        "input": {
            "kind": "command",
            "chars": len(text),
            "sha256": hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(),
        },
        "policy": {"version": policy["policy_version"], **stats},
        "root": root,
        "depth": depth,
    }
    if depth > MAX_NESTED_AUDIT:
        receipt.update(_parse_failure_receipt(text, policy,
                                              "audit nesting too deep", "nesting"))
        receipt["verdict"] = "unknown"
        return receipt

    # raw-text regex rules run BEFORE parsing: some catastrophic shapes
    # (fork bombs) are unparseable but still perfectly identifiable
    raw_hits = _run_regex_rules(text, _ContextShim(policy))
    raw_verdict = _max_verdict([_verdict_for(policy, h.rule_id)
                                for h in raw_hits]) if raw_hits else "allow"

    try:
        chain = split_chain(text)
    except ParseError as exc:
        receipt.update(_parse_failure_receipt(text, policy,
                                              f"cannot parse: {exc}", "parse"))
        receipt["verdict"] = _max_verdict(["unknown", raw_verdict])
        if raw_hits:
            receipt["raw_hits"] = _hit_dicts(raw_hits, policy)
        return receipt
    except LimitExceeded as exc:
        receipt.update(_parse_failure_receipt(text, policy,
                                              f"limit exceeded: {exc}", "limit"))
        receipt["verdict"] = _max_verdict(["unknown", raw_verdict])
        if raw_hits:
            receipt["raw_hits"] = _hit_dicts(raw_hits, policy)
        return receipt
    except RecursionError:
        receipt.update(_parse_failure_receipt(text, policy,
                                              "recursion limit while parsing",
                                              "recursion"))
        receipt["verdict"] = _max_verdict(["unknown", raw_verdict])
        receipt["raw_hits"] = _hit_dicts(raw_hits, policy)
        return receipt

    ctx = Context(policy=policy, root=root)
    if not chain.segments:
        receipt.update({
            "verdict": _max_verdict(["allow", raw_verdict]),
            "exit_code": EXIT_CODES[_max_verdict(["allow", raw_verdict])],
            "segments": [],
            "heredocs": [],
            "batch_hits": _hit_dicts(raw_hits, policy),
            "notes": ["empty input: nothing to analyze"] if not raw_hits
                     else ["empty segments but raw-text rule hits"],
            "residual_risk": RESIDUAL_RISK,
            "limitations": RESIDUAL_RISK[1],
        })
        return receipt

    body = _audit_chain(chain, policy, ctx, depth)
    body["verdict"] = _max_verdict([body["verdict"], raw_verdict])
    if raw_hits:
        body["raw_hits"] = _hit_dicts(raw_hits, policy)
    receipt.update(body)
    receipt["exit_code"] = EXIT_CODES[receipt["verdict"]]
    receipt["residual_risk"] = RESIDUAL_RISK
    receipt["limitations"] = RESIDUAL_RISK[1]
    return receipt


def audit_plan(text: str, policy: Optional[dict] = None,
               policy_path: Optional[str] = None,
               root: Optional[str] = None) -> dict:
    """Audit a plan file: one shell command per line. Lines starting with
    ``#`` are skipped; a leading ``$ `` is stripped; trailing backslash
    joins continuation lines. Returns a combined receipt."""
    if policy is None:
        policy = load_policy(policy_path)
    stats = policy_stats(policy)
    receipt: Dict[str, Any] = {
        "schema": "cmdbouncer/plan-v1",
        "tool": f"cmdbouncer {__version__}",
        "input": {
            "kind": "plan",
            "chars": len(text),
            "sha256": hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(),
        },
        "policy": {"version": policy["policy_version"], **stats},
        "root": root,
    }
    if len(text) > 200_000:
        receipt.update({
            "verdict": "unknown", "exit_code": 2,
            "commands": [],
            "notes": [f"plan exceeds 200,000 characters ({len(text)})"],
        })
        return receipt

    lines = text.split("\n")
    commands: List[str] = []
    buf = ""
    for ln in lines:
        stripped = ln.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += stripped
        commands.append(buf)
        buf = ""
    if buf:
        commands.append(buf)

    command_receipts = []
    for raw in commands:
        cmd = raw.strip()
        if not cmd or cmd.startswith("#"):
            continue
        if cmd.startswith("$ "):
            cmd = cmd[2:]
        if not cmd:
            continue
        command_receipts.append(audit_command(cmd, policy=policy, root=root))

    verdicts = [c["verdict"] for c in command_receipts] or ["allow"]
    overall = _max_verdict(verdicts)
    receipt.update({
        "verdict": overall,
        "exit_code": EXIT_CODES[overall],
        "command_count": len(command_receipts),
        "commands": command_receipts,
    })
    return receipt
