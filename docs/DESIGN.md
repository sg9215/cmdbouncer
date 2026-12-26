# cmdbouncer — Design & Architecture

This document explains how cmdbouncer works internally and why it is built
the way it is. For the security model, see docs/SECURITY.md.

## Goals

1. **Informed consent, fast.** When an agent proposes a shell command, a
   human needs to understand what is dangerous about it in seconds, with
   evidence, not vibes.
2. **Fail-safe by default.** Everything the auditor cannot analyze safely
   yields UNKNOWN — an explicit "needs review" — never a silent ALLOW.
3. **Inert.** The tool itself must never execute, fetch, or write
   anything while auditing.
4. **Zero dependencies.** Pure stdlib; the whole thing is importable from
   a checkout with no install step.

## Pipeline

```
command text
   │
   ▼
lex(text)                    tokenizer.py
   │  bounded single-pass scanner: quotes, escapes, $()/<()/>()/` depth,
   │  chain operators, redirections (incl. fd dupes), heredoc bodies
   │  → events: WORD / OP / REDIR / HEREDOC / NEWLINE (each positioned)
   ▼
split_chain(events)          tokenizer.py
   │  assembles Segments (argv + redirects + joins + pipe/bg flags)
   │  and Heredocs (marker, body, declaring segment)
   ▼
_audit_chain(chain)          engine.py
   │  per segment:
   │    - 15 per-segment detectors (detectors.py)
   │    - privilege strip → synthetic inner segment → recursive detectors
   │    - interpreter detection (sudo/exec/nohup/timeout-stripped):
   │        -c/-e code     → nested audit_command
   │        os.system(..)  → extract embedded command → nested audit
   │        heredoc bodies → nested audit (SF-PARSE-002 on parse failure)
   │        here-strings  → nested audit
   │    - regex_rules over segment text
   │  batch-level detectors across the whole chain:
   │    pipe-to-shell correlation, download-then-execute correlation,
   │    exfil correlation, yes|, while-true, variable indirection
   ▼
aggregate + receipt          engine.py + receipt.py
   │  verdict = max severity over all hits (allow<confirm<unknown<deny)
   │  receipt = per-segment hits, batch hits, raw regex hits, notes,
   │            residual_risk block; secret-shape redaction on render
   ▼
CLI / library consumer
```

## Key design decisions

### Custom lexer instead of `shlex`
`shlex` drops operator semantics (we need `&&` vs `&` vs `|` boundaries),
does not know about heredoc bodies, and cannot track `$(` nesting depth.
The custom lexer is bounded (caps on chars, events, depth), and every
quirk is pinned by unit tests. Unsupported syntax (subshells, function
definitions, unbalanced quotes) raises `ParseError`, which becomes
UNKNOWN — a deliberate fail-safe rather than best-effort guessing.

### Heredoc bodies are data
The lexer consumes heredoc bodies inline (after the line that declares
them) so their content never pollutes the outer chain. Bodies are then
audited as nested scripts **only** when the declaring command is an
interpreter — writing a Markdown file containing "rm -rf /" must not be
flagged as executing it.

### Policy = data, detectors = code
All binary name sets, path tables, per-rule verdicts, and explanations
live in `policy_default.json`. Structural logic (how to strip sudo, what
makes a target catastrophic) lives in tested code. This split keeps the
rubric reviewable and user-extensible while keeping behavior verifiable.

### Correlation, not just per-line checks
Several attack patterns only exist across links: `curl -o s.sh && sh
s.sh` (each line alone looks fine), `env | curl ...` (a dump becomes
exfiltration only through the pipe), `D=/; rm -rf $D` (assignment changes
the target). The engine therefore keeps batch context: downloader-written
files, assignments, and pipe lineage.

### Severity is monotonic
`allow < confirm < unknown < deny`, and the process exit code mirrors it
(0/1/2/3), so harnesses can gate on exit codes without parsing JSON.
UNKNOWN outranks CONFIRM because "we could not understand it" is strictly
worse than "we understood it and it needs consent".

### Redaction over fidelity (for receipts)
Receipts are meant to be pasted into issues and tickets. Token-shaped
literals (long base64/hex runs, API-key shapes, JWTs) are redacted at
render time. Programmatic consumers needing raw text read the engine
receipt directly.

## Rule taxonomy (17 categories)

FS filesystem-destructive · PRV privilege · NET network · PKG
package-exec · PERSIST persistence · HIST history-tampering · SEC
secrets-access · PROC process-control · OBF obfuscation · VCS
vcs-destructive · SYS system-files · RES resource-bomb · SCOPE path-scope
· PARSE parse · ENV environment · plus the network-adjacent categories
surfaced by NET-001/002/004/005.

Every rule id is covered by at least one test
(`tests/unit/test_engine.py::RULE_COVERAGE` enforces it), so no dead
rules accumulate silently.

## Scaling and limits

| Cap | Value | Behavior when exceeded |
|---|---|---|
| command length | 20,000 chars | LimitExceeded → UNKNOWN |
| plan length | 200,000 chars | UNKNOWN |
| segments | 200 | LimitExceeded → UNKNOWN |
| lexer events | 4,000 | LimitExceeded → UNKNOWN |
| substitution depth | 8 | LimitExceeded → UNKNOWN |
| heredoc body | 50,000 chars | LimitExceeded → UNKNOWN |
| nested audit depth | 5 | UNKNOWN |
| regex rules | 200 × 500 chars | PolicyError at load |

The audit itself is linear-ish in input size; the adversarial suite
asserts pathological inputs (deep nesting, huge plans, long chains)
terminate quickly.
