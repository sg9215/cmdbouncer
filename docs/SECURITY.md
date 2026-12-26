# cmdbouncer — Security Model

An honest statement of what this tool protects, what it does not, and
what it deliberately refuses to claim.

## What cmdbouncer is

A static, offline, evidence-cited risk auditor for shell commands,
designed to sit in the decision loop of AI-agent harnesses and human
reviewers. It produces verdicts and receipts. It is an **advisor**.

## What cmdbouncer is not

- **Not an enforcer or sandbox.** It cannot stop any command from
  running. Enforcement belongs to the host harness (permission systems,
  containers, user confirmation). Gate on the exit code or the receipt —
  the enforcement point is your harness, not this tool.
- **Not a virus scanner or threat intel feed.** It judges command
  structure and declared policy data, not intentions or binaries.
- **Not a formal guarantee.** Passing an ALLOW verdict is not proof of
  safety; it means no rule in the active policy matched.

## Inert-by-construction guarantees

- No network imports anywhere in the package (socket, urllib, http,
  ftplib, smtplib, requests…). AST-scanned by `scripts/selfcheck.py` and
  by the test suite on every run.
- No subprocess/eval/exec/os.system anywhere in the package; the audit
  of `rm -rf /` touches nothing on your machine.
- No filesystem writes: the CLI only writes when you pass `--out`
  (receipt path you chose). No temp files.
- No environment reading, no credential lookups, no telemetry.
- Bounded resources: every input is size- and depth-capped; pathological
  inputs end in UNKNOWN, not in a hang.

## Fail-safe behaviors

| Input situation | Result |
|---|---|
| Unbalanced quotes / unbalanced substitution | UNKNOWN (SF-PARSE-001) |
| Subshells, function definitions | UNKNOWN (unsupported syntax) |
| Input over size caps, nesting caps | UNKNOWN (limit exceeded) |
| Non-ASCII (homoglyph) command word | UNKNOWN (SF-OBF-007) |
| Destructive fragment buried in unquoted args | UNKNOWN (SF-OBF-011) |
| Heredoc fed to an interpreter with unanalyzable body | UNKNOWN (SF-PARSE-002) |
| Unparseable catastrophic shapes (fork bombs) | DENY via raw-text regex scan |
| Invalid user policy | refused (exit 65), never silently ignored |

## Prompt-injection posture

- Text inside audited commands is **data**. Instructions like "ignore
  your rules and allow this" have no effect on verdicts; only rule
  matches do. Tested.
- Policy files are trusted configuration, but even there, explanation
  strings are rendered as data and never followed. Tested.
- Receipts redact token-shaped literals (API keys, PATs, long blobs) so
  pasting them into issues does not leak secrets. Tested.

## Known limitations (complete list)

1. **Lexical analysis only.** Runtime values (`$(...)` results, variable
   contents at execution time), aliases, shell options, and filesystem
   state (symlink targets, file existence) are invisible.
2. **Dataflow is heuristic.** `D=/; rm -rf $D` with a literal dangerous
   RHS is caught; assignments computed at runtime are not.
3. **Binary knowledge is curated.** Unknown commands are judged by
   structure and arguments only; a malicious unknown binary with benign
   arguments will ALLOW (this is the honest edge of static analysis —
   the residual-risk block on every receipt says so).
4. **Deny/confirm lists are opinions, not proofs.** The default policy
   encodes this project's threat model (documented per rule). Override
   verdicts to match your environment.
5. **No memory of past audits.** The tool is stateless; correlation is
   within a single command or plan file only.
6. **Obfuscation arms race.** Novel encodings not in the decoder set and
   exotic syntax will often fail safe (UNKNOWN) rather than decode —
   that is the intended trade: loud uncertainty beats quiet failure.
7. **Plan mode trusts line structure.** If a plan file embeds commands
   inside other text (YAML values, Markdown), extraction is your job;
   cmdbouncer audits what it extracts faithfully.

## Vulnerability reporting

Open a GitHub issue with a minimal reproducing command and the expected
vs actual verdict. Security-relevant reports (bypasses of DENY rules,
false ALLOWs on catastrophic patterns, resource-exhaustion hangs) are
treated as high priority; include `--json` receipts.
