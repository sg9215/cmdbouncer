"""Command-line interface for cmdbouncer.

Exit-code contract (stable, documented):
    0  allow    - nothing suspicious found
    1  confirm  - a rule hit requires explicit human consent
    2  unknown  - the command could not be analyzed safely (fail-safe)
    3  deny     - a catastrophic pattern matched
   64  usage error (bad arguments)
    65  configuration error (invalid policy file)

The CLI never executes audited commands, never writes files unless
``--out`` is given, and performs no network access.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from cmdbouncer._version import __version__
from cmdbouncer.engine import EXIT_CODES, audit_command, audit_plan
from cmdbouncer.policy import PolicyError, load_policy, policy_stats
from cmdbouncer.receipt import receipt_to_json, render_human

EXIT_USAGE = 64
EXIT_POLICY = 65


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cmdbouncer",
        description=("The bouncer for AI-agent shell commands: static, "
                     "chain-aware, obfuscation-aware risk verdicts with "
                     "evidence-cited receipts. Advisor only - it never "
                     "executes anything it audits."))
    p.add_argument("--version", action="version",
                   version=f"cmdbouncer {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("check", help="audit a single shell command")
    pk.add_argument("command", help="the shell command to audit, quoted")
    pk.add_argument("--json", action="store_true", help="JSON receipt instead of text")
    pk.add_argument("--policy", default=None, help="path to a user policy JSON (merged over defaults)")
    pk.add_argument("--root", default=None, help="project root for scope checks (SF-SCOPE-001)")

    pp = sub.add_parser("plan", help="audit a plan file (one command per line)")
    pp.add_argument("file", help="path to the plan file")
    pp.add_argument("--json", action="store_true", help="JSON receipt instead of text")
    pp.add_argument("--policy", default=None, help="path to a user policy JSON")
    pp.add_argument("--root", default=None, help="project root for scope checks")
    pp.add_argument("--max-commands", type=int, default=500,
                    help="refuse plans with more than this many commands (default 500)")

    po = sub.add_parser("policy", help="show policy statistics or lint a policy")
    po.add_argument("action", choices=["show", "lint"], nargs="?", default="show")
    po.add_argument("--policy", default=None, help="path to a user policy JSON")

    pe = sub.add_parser("explain", help="explain a rule id")
    pe.add_argument("rule_id", help="e.g. SF-NET-001")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.cmd == "check":
            policy = load_policy(args.policy)
            receipt = audit_command(args.command, policy=policy, root=args.root)
            return _emit(receipt, args.json)

        if args.cmd == "plan":
            policy = load_policy(args.policy)
            path = Path(args.file)
            try:
                text = path.read_text(encoding="utf-8", errors="strict")
            except OSError as exc:
                print(f"cmdbouncer: cannot read plan file: {exc}", file=sys.stderr)
                return EXIT_USAGE
            receipt = audit_plan(text, policy=policy, root=args.root)
            if receipt.get("command_count", 0) > args.max_commands:
                print(f"cmdbouncer: plan has {receipt['command_count']} commands "
                      f"(--max-commands is {args.max_commands}); refusing",
                      file=sys.stderr)
                return EXIT_USAGE
            return _emit(receipt, args.json)

        if args.cmd == "policy":
            policy = load_policy(args.policy)
            stats = policy_stats(policy)
            if args.action == "lint":
                print(f"policy OK: version {policy['policy_version']}")
                print(f"  rules: {stats['rules']} structural + "
                      f"{stats['regex_rules']} regex = {stats['total_rules']}")
                print(f"  categories: {stats['categories']}")
                return 0
            print(json.dumps({"policy_version": policy["policy_version"], **stats},
                             indent=2))
            return 0

        if args.cmd == "explain":
            policy = load_policy(None)
            for r in policy.get("rules", []) + policy.get("regex_rules", []):
                if r["id"] == args.rule_id:
                    print(f"{r['id']}  [{r['category']}]  -> {r['verdict'].upper()}")
                    print(f"  {r.get('title', '')}")
                    print(f"  {r.get('explanation', '')}")
                    return 0
            print(f"cmdbouncer: no rule {args.rule_id!r}", file=sys.stderr)
            return EXIT_USAGE

        parser.error(f"unknown command {args.cmd!r}")
        return EXIT_USAGE

    except PolicyError as exc:
        print(f"cmdbouncer: policy error: {exc}", file=sys.stderr)
        return EXIT_POLICY
    except BrokenPipeError:
        return 0


def _emit(receipt, as_json: bool) -> int:
    if as_json:
        print(receipt_to_json(receipt))
    else:
        print(render_human(receipt))
    return receipt.get("exit_code", EXIT_CODES["unknown"])


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
