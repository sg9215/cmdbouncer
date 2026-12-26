"""cmdbouncer — the bouncer for AI-agent shell commands.

Static, chain-aware, obfuscation-aware risk verdicts for shell commands
BEFORE an agent runs them. Offline, zero-dependency, evidence-cited.

This tool is an ADVISOR, not an enforcer or a sandbox: it never executes
the commands it audits and it cannot stop anyone from running anything.
The host agent harness must enforce the verdict.

Verdicts, from least to most severe:
    ALLOW   (0)  nothing suspicious found
    CONFIRM (1)  rule hit that requires explicit human consent
    UNKNOWN (2)  the command could not be analyzed safely (fail-safe)
    DENY    (3)  a catastrophic pattern matched

Public API:
    audit_command(text, policy=None, root=None) -> dict receipt
    audit_plan(text, policy=None, root=None)    -> dict receipt (one per line)
"""

from cmdbouncer._version import __version__
from cmdbouncer.engine import audit_command, audit_plan

__all__ = ["audit_command", "audit_plan", "__version__"]
