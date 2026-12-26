# Changelog

All notable changes to cmdbouncer are documented here. The format follows
Keep a Changelog; versioning is SemVer.

## [1.0.0] - 2026-12-26

### Added
- Bounded, custom shell-command tokenizer: chain splitting (`&& || ; | &`,
  newlines), quote/escape fidelity, `$(...)`/`<(...)`/backtick depth
  tracking, redirection parsing (incl. `2>`, `&>`, fd dupes, here-strings),
  and heredoc-body extraction with `<<-` tab stripping.
- 16 structural detectors driven by declarative policy data:
  filesystem destruction, device writes, privilege escalation (with inner
  command re-analysis), recursive 777, mounts, user database changes,
  network clients (localhost-exempt), `/dev/tcp` sockets, pipe-to-shell,
  decode-to-shell, download-then-execute chain correlation, secret
  exfiltration (env dumps and credential files into network clients),
  package-manager installs, persistence (cron/systemd/launchd/init files/
  git hooks), shell-history tampering, credential-store reads, env dumps,
  sensitive variable assignments, command substitution in assignments,
  IFS manipulation, eval/exec, interpreter one-liners with dynamic
  execution, deep substitution, printf escape assembly, alias shadowing,
  history expansion, non-ASCII (homoglyph) command words, destructive
  fragments buried in argument position, VCS destructive ops, process
  control, fork bombs, unbounded loops, project-root scope escalation.
- Verdict model: ALLOW (0) / CONFIRM (1) / UNKNOWN (2, fail-safe) /
  DENY (3) with a documented exit-code contract.
- Evidence-cited receipts (JSON schema `cmdbouncer/audit-v1` and human
  sheet) with secret-shape redaction and a fixed residual-risk block.
- Declarative default policy (47 structural + 4 regex rules) with user
  overrides, verdict overrides, and a safety lint for user regexes.
- Nested audits: `sudo`-stripped inner commands, interpreter `-c` code,
  heredoc bodies fed to shells, embedded `os.system`/`subprocess` strings.
- Plan mode (`cmdbouncer plan`) for per-command audits of command files.
- CLI (`python -m cmdbouncer`) with check/plan/policy/explain subcommands.
- Test suite: 111 tests (unit + adversarial matrix), 28-case verdict
  matrix, and integrity selfcheck (AST audit for network/exec imports,
  receipt schema validation, demo).
