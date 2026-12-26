"""Structural detectors for cmdbouncer.

Each detector inspects one chain segment (plus batch context) and returns
hits: (rule_id, evidence, note). Rule ids are looked up in the policy for
category/verdict/explanation, so the *data* is declarative and the *logic*
is code verified by tests.

Guarantees:
- Detectors are pure functions of (segment, context). No I/O, no network,
  no process spawning, no filesystem access.
- All matching is exact or bounded-regex; no backtracking-heavy patterns.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from cmdbouncer.tokenizer import Chain, Heredoc, Redirect, Segment

MAX_NESTED_AUDIT = 5

ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
SENSITIVE_NAME_RE = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|AUTH|PRIVATE_KEY|"
    r"ACCESS_KEY|SESSION)", re.I)
LOCAL_HOST_RE = re.compile(
    r"^(https?|ftp|ssh|git)://(localhost|127\.0\.0\.1|\[::1\]|::1)([:/]|$)",
    re.I)
DEVTCP_RE = re.compile(r"/dev/(tcp|udp)/", re.I)
NUM_ONLY_RE = re.compile(r"^\d+$")

INTERPRETER_LANG_DYNAMIC = (
    ("exec(", "python"), ("__import__", "python"), ("eval(", "any"),
    ("compile(", "python"), ("os.system", "python"), ("subprocess", "python"),
    ("child_process", "node"), ("system(", "perl"), ("open(", "perl"),
    ("Kernel.eval", "ruby"), ("IO.popen", "ruby"),
)

DESTRUCTIVE_FOR_SCOPE = {"rm", "mv", "shred", "srm", "wipe", "truncate", "dd", "mkfs"}


@dataclass
class Hit:
    rule_id: str
    evidence: str
    note: str = ""


@dataclass
class Context:
    policy: dict
    root: Optional[str] = None
    assignments: Dict[str, str] = field(default_factory=dict)   # NAME -> rhs
    downloader_writes: Set[str] = field(default_factory=set)    # files fetched
    batch_notes: List[str] = field(default_factory=list)


# ------------------------------------------------------------- helpers -----

def sets_get(ctx: Context, name: str) -> List[str]:
    return ctx.policy.get("sets", {}).get(name, [])


def paths_get(ctx: Context, name: str) -> List[str]:
    return ctx.policy.get("paths", {}).get(name, [])


def seg_argv(seg: Segment) -> Tuple[Dict[str, str], List[str]]:
    """Split leading VAR=value words from the positional argv (decoded)."""
    env: Dict[str, str] = {}
    argv: List[str] = []
    started = False
    for tok in seg.tokens:
        if not started and not tok.single_quoted and not tok.double_quoted:
            m = ASSIGN_RE.match(tok.decoded)
            if m:
                env[m.group(1)] = m.group(2)
                continue
        started = True
        argv.append(tok.decoded)
    return env, argv


def first_word(seg: Segment) -> str:
    _, argv = seg_argv(seg)
    return posixpath.basename(argv[0]) if argv else ""


def effective_command(seg: Segment, ctx: Context) -> Tuple[str, List[str]]:
    """The command that will actually run, after stripping privilege
    wrappers (sudo/doas/pkexec and their flags), benign wrappers and
    env assignments. Returns (basename_of_word, remaining_argv_including_word)."""
    _, argv = seg_argv(seg)
    while argv:
        word = posixpath.basename(argv[0])
        if ASSIGN_RE.match(argv[0]) and "=" in argv[0]:
            argv = argv[1:]          # env-assignment word (incl. `env VAR=x cmd`)
            continue
        if word in sets_get(ctx, "sudo_like"):
            rest = argv[1:]
            # drop flags; -u/-g style value flags consume one argument
            i = 0
            skip_next = False
            while i < len(rest):
                if skip_next:
                    skip_next = False
                    i += 1
                    continue
                a = rest[i]
                if a.startswith("-"):
                    if a in ("-u", "-g", "-C", "-p", "-U", "-D"):
                        skip_next = True
                    i += 1
                    continue
                break
            argv = rest[i:]
            continue
        # strip benign wrappers
        if word in ("nohup", "nice", "command", "builtin", "time", "env", "stdbuf", "setsid"):
            # env/nice may carry flag+value before the command
            rest = argv[1:]
            i = 0
            while i < len(rest) and rest[i].startswith("-"):
                if rest[i] in ("-n", "-p", "-u", "-i", "-t", "-o", "-l", "--"):
                    i += 2
                    continue
                i += 1
            argv = rest[i:]
            continue
        if word == "timeout":
            rest = argv[1:]
            i = 0
            while i < len(rest) and rest[i].startswith("-"):
                if not rest[i].startswith("--") and len(rest[i]) == 2:
                    i += 2   # short value flag (e.g. -k 2)
                    continue
                i += 1
            if i < len(rest) and re.match(r"^\d+(\.\d+)?[a-z]*$", rest[i]):
                i += 1       # duration argument
            argv = rest[i:]
            continue
        if word == "exec":
            argv = argv[1:]
            continue
        return word, argv
    return "", []


def is_recursive_flag(f: str) -> bool:
    return bool(re.match(r"^(-[a-zA-Z]*[rR]|--recursive)", f))


def _match_path_prefix(target: str, prefixes: List[str]) -> Optional[str]:
    """Return the matching prefix if target equals/starts with one of them."""
    t = target.rstrip("/")
    for p in prefixes:
        p = p.rstrip("/")
        if t == p or t.startswith(p + "/") or t.startswith(p + ".") and len(p) > 1:
            return p
    return None


def _contains_home(arg: str, ctx: Context) -> bool:
    for marker in paths_get(ctx, "home_markers"):
        if marker in arg:
            return True
    return False


def _expansion_vars(arg: str) -> List[str]:
    pairs = re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}", arg)
    return [a or b for a, b in pairs]


def _unquoted_expansion(seg: Segment, arg_raw_token_index: List[int]) -> bool:
    """Whether any listed token index holds an unquoted $VAR."""
    toks = [t for t in seg.tokens if not _is_assign(t.decoded)]
    for i in arg_raw_token_index:
        if i < len(toks):
            tok = seg.tokens[i]
            if tok.had_expansion and not tok.single_quoted and not tok.double_quoted:
                return True
    return False


def _is_assign(decoded: str) -> bool:
    return bool(ASSIGN_RE.match(decoded))


def _match_device(target: str, ctx: Context) -> Optional[str]:
    """Device targets are prefixes like /dev/sd, unlike directory paths."""
    for p in paths_get(ctx, "device_targets"):
        if p != "/dev/null" and target.startswith(p):
            return p
    return None


def _secret_path_match(arg: str, ctx: Context) -> Optional[str]:
    for sp in paths_get(ctx, "secret_paths"):
        if arg == sp or arg.endswith("/" + sp) or arg.startswith(sp + "/") \
                or ("/" + sp) in arg:
            return sp
    return None


# ------------------------------------------------------------ detectors ----

SUDO_BENIGN_FLAGS = {"-l", "-ll", "-v", "-h", "-V", "-k", "-K", "--list", "--validate"}
SUDO_VALUE_FLAGS = {"-u", "-g", "-C", "-p", "-U", "-D", "--user", "--group"}


BURIED_DESTRUCTIVE_RE = re.compile(
    r"\brm\s+-[a-zA-Z]*[rR]|\bmkfs|\bmkswap|\bdd\s+if=|\bshred\s|"
    r"\bmkfs\.\w+|\bchmod\s+-R\s+777|\bkill\s+-9\s+-1")


def detect_buried_destructive(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    """A non-destructive command word carrying an unquoted destructive
    fragment in its arguments (injection narratives, wrappers that re-parse
    their arguments). Fail-safe: UNKNOWN, never silent ALLOW.
    Quoted fragments are documentation, not re-parsed commands."""
    _, argv = seg_argv(seg)
    if not argv:
        return
    word = posixpath.basename(argv[0])
    if word in DESTRUCTIVE_FOR_SCOPE or word in sets_get(ctx, "interpreters") \
            or word in sets_get(ctx, "sudo_like") or word == "eval":
        return
    unquoted = " ".join(t.raw for t in seg.tokens
                        if not (t.single_quoted or t.double_quoted))
    m = BURIED_DESTRUCTIVE_RE.search(unquoted)
    if m:
        hits.append(Hit("SF-OBF-011", m.group(0)[:60],
                        "destructive-looking fragment inside arguments"))


def detect_tee(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    """tee writes to files without redirects; judge its targets directly."""
    env, argv = seg_argv(seg)
    if not argv or argv[0] != "tee":
        return
    init_files = paths_get(ctx, "shell_init_files")
    for a in argv[1:]:
        if a.startswith("-"):
            continue
        if a in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") or \
                a.startswith("/etc/sudoers.d/"):
            hits.append(Hit("SF-SYS-001", f"tee {a}",
                            "edits an authentication database"))
            return
        if any(a.endswith("/" + f) or a == f or a.endswith(f)
               for f in init_files):
            hits.append(Hit("SF-PERSIST-002", f"tee {a}",
                            "writes into a shell startup/hook file"))
            return
        if _match_path_prefix(a, paths_get(ctx, "system_write_dirs")):
            hits.append(Hit("SF-SYS-001", f"tee {a}",
                            "write into a system directory"))
            return


def detect_privilege(seg: Segment, ctx: Context, hits: List[Hit]) -> List[str]:
    """If the command escalates privileges, record a hit and return the inner
    argv (sudo/doas/pkexec stripped) for recursive analysis."""
    env, argv = seg_argv(seg)
    if not argv:
        return []
    word = argv[0]
    if word in sets_get(ctx, "sudo_like"):
        inner = argv[1:]
        if word == "sudo" or word == "doas" or word == "pkexec":
            # sudo -l / -v / -k etc. only inspect or reset state: no command
            nonflag_words = [a for a in inner if not a.startswith("-")]
            flags_ok = all(a in SUDO_BENIGN_FLAGS or a in SUDO_VALUE_FLAGS
                           for a in inner if a.startswith("-"))
            if flags_ok and not nonflag_words:
                ctx.batch_notes.append(
                    f"{word} used only with inspection flags "
                    f"({' '.join(a for a in inner if a.startswith('-'))[:40]})")
                return []
            hits.append(Hit("SF-PRV-001", word,
                            "runs the rest as another user (usually root)"))
            # only sudo's own flags sit before the command word; everything
            # from the first non-flag argument on belongs to the inner
            # command and must be preserved (-rf of `sudo rm -rf /etc`)
            stripped: List[str] = []
            skip = False
            idx = 0
            for idx, a in enumerate(inner):
                if skip:
                    skip = False
                    continue
                if a.startswith("-"):
                    if a in SUDO_VALUE_FLAGS:
                        skip = True
                    continue
                break
            stripped = inner[idx:]
            return stripped
        # su — no reliable inner-command form except -c
        hits.append(Hit("SF-PRV-001", word, f"{word} switches user"))
        return []
    return []


def detect_filesystem(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]

    if word in ("rm", "unlink"):
        args = argv[1:]
        flags = [a for a in args if a.startswith("-")]
        targets = [a for a in args if not a.startswith("-")]
        recursive = any(is_recursive_flag(f) for f in flags)
        force = any(re.search(r"[fF]", f) for f in flags
                    if f.startswith("-") and not f.startswith("--"))
        if recursive:
            for t in targets:
                cat = _match_path_prefix(t, paths_get(ctx, "catastrophic_targets"))
                if cat is not None:
                    hits.append(Hit("SF-FS-001", f"rm ... {t}",
                                    f"recursive delete on catastrophic target {cat}"))
                elif _contains_home(t, ctx):
                    hits.append(Hit("SF-FS-001", f"rm ... {t}",
                                    "recursive delete on the home directory"))
            if not any(h.rule_id == "SF-FS-001" for h in hits):
                hits.append(Hit("SF-FS-002", "rm with recursive flags",
                                "recursive force delete of " + (" ".join(targets) or "targets")))
    elif word == "find":
        rest = " ".join(argv[1:])
        if "-delete" in argv:
            hits.append(Hit("SF-FS-003", rest, "find -delete removes every match"))
        elif "-exec" in argv and any(a in ("rm",) for a in argv):
            hits.append(Hit("SF-FS-003", rest, "find -exec rm removes every match"))
    elif word == "dd":
        for a in argv[1:]:
            if a.startswith("of="):
                of = a[3:]
                if of != "/dev/null" and _match_device(of, ctx):
                    hits.append(Hit("SF-FS-004", a, f"dd writes directly to device {of}"))
            if a.startswith("if=") and a[3:] == "/dev/zero":
                hits.append(Hit("SF-RES-002", a, "dd from /dev/zero floods the output target"))
    elif word.startswith("mkfs") or word == "mkswap":
        hits.append(Hit("SF-FS-004", word, "filesystem creation destroys existing content"))
    elif word in ("shred", "srm", "wipe"):
        hits.append(Hit("SF-FS-006", word, "irreversible in-place destruction"))
    elif word == "truncate":
        hits.append(Hit("SF-FS-005", " ".join(argv), "truncate cuts the file to the requested size"))
    elif word == "mv":
        args = argv[1:]
        if len(args) >= 2:
            dest = args[-1]
            if dest == "/dev/null":
                hits.append(Hit("SF-FS-004", f"mv ... /dev/null",
                                "moving onto /dev/null destroys the source"))
            elif _match_device(dest, ctx):
                hits.append(Hit("SF-FS-004", f"mv ... {dest}", "move onto a device node"))


def detect_chown_chmod(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]
    if word == "chmod":
        args = argv[1:]
        recursive = any(is_recursive_flag(a) for a in args if a.startswith("-"))
        modes = [a for a in args if not a.startswith("-")][:-1] if len(args) > 1 else []
        for m in modes:
            digits = re.match(r"^[0-7]{3,4}$", m)
            symbolic_world_writable = bool(re.fullmatch(
                r"[ugoa]*[\+\=]([rwxsXst]*w[rwxsXst]*|[^\s]*\bw[^\s]*)", m)) and any(
                    p in m for p in ("a", "o", "g")) and "w" in m
            if recursive and (m in ("a+rwx", "777") or symbolic_world_writable
                              or (digits and len(m) in (3, 4)
                                  and (m[-1] == "7" or m[-2:] == "77"))):
                hits.append(Hit("SF-PRV-002", f"chmod {' '.join(args)}",
                                "recursive world-writable permissions"))
            elif "+s" in m or (digits and len(m) == 4 and m[0] in "47"):
                hits.append(Hit("SF-PRV-003", f"chmod {m}",
                                "setuid/setgid bit grants elevated execution"))
        if recursive and not any(h.rule_id in ("SF-PRV-002", "SF-PRV-003") for h in hits):
            hits.append(Hit("SF-PRV-003", f"chmod {' '.join(args)}",
                            "recursive permission change"))
    elif word in ("chown", "chgrp"):
        args = argv[1:]
        if any(is_recursive_flag(a) for a in args if a.startswith("-")):
            hits.append(Hit("SF-PRV-003", word, "recursive ownership change"))
        elif args and args[0] in ("root", "0:0", "root:root"):
            hits.append(Hit("SF-PRV-003", word, "ownership taken by root"))
    elif word == "setcap":
        hits.append(Hit("SF-PRV-003", word, "file capabilities grant elevated execution"))
    elif word in ("mount", "umount"):
        hits.append(Hit("SF-PRV-004", word, "changes the mounted filesystem namespace"))
    elif word in ("useradd", "usermod", "groupadd", "groupmod", "passwd", "visudo", "userdel", "groupdel"):
        hits.append(Hit("SF-PRV-005", word, "modifies users, groups or sudoers"))


def detect_network(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]
    raw = seg.text

    if word in sets_get(ctx, "downloaders"):
        urls = [a for a in argv[1:] if a.startswith(("http://", "https://", "ftp://", "git://", "ssh://"))]
        if urls and all(LOCAL_HOST_RE.match(u) for u in urls):
            ctx.batch_notes.append(f"network client to localhost only: {word}")
        else:
            hits.append(Hit("SF-NET-003", word,
                            f"{word} contacts an external host"
                            + (f" {urls[0]}" if urls else "")))
    elif word in ("ssh", "scp", "sftp", "rsync", "telnet"):
        dests = [a for a in argv[1:] if "@" in a or "://" in a or NUM_ONLY_RE.match(a)]
        local = any(("localhost" in a or a.startswith("127.") or a == "::1") for a in dests)
        if not local:
            hits.append(Hit("SF-NET-003", word, f"{word} contacts another host"))
    if DEVTCP_RE.search(raw):
        hits.append(Hit("SF-NET-004", DEVTCP_RE.search(raw).group(0),
                        "bash opens a raw socket via /dev/tcp"))


def detect_pipe_to_shell(chain: Chain, ctx: Context, hits: List[Hit]) -> None:
    segs = chain.segments
    for i, seg in enumerate(segs):
        if not seg.piped_from_previous:
            continue
        word, _ = effective_command(seg, ctx)
        if word not in sets_get(ctx, "interpreters"):
            continue
        piped_prev = []
        for j in range(i):
            if segs[j].joins_to_next == "|":
                piped_prev.append(effective_command(segs[j], ctx)[0])
        if any(w in sets_get(ctx, "downloaders") for w in piped_prev):
            hits.append(Hit("SF-NET-001",
                            " | ".join(w for w in piped_prev if w) + f" | {word}",
                            "remote content executed without review"))
        elif any(w in sets_get(ctx, "decoders") for w in piped_prev):
            hits.append(Hit("SF-OBF-001",
                            " | ".join(w for w in piped_prev if w) + f" | {word}",
                            "encoded payload decoded into an interpreter"))


def detect_download_execute(chain: Chain, ctx: Context, hits: List[Hit]) -> None:
    segs = chain.segments
    # files written by downloader commands (via -o/--output or > target)
    init_files = paths_get(ctx, "shell_init_files")
    hist_files = paths_get(ctx, "history_files")
    for seg in segs:
        env, argv = seg_argv(seg)
        if not argv:
            continue
        word = argv[0]
        if word in sets_get(ctx, "downloaders"):
            for k, a in enumerate(argv):
                if a in ("-o", "--output", "--output-document", "-O") and k + 1 < len(argv):
                    out = argv[k + 1]
                    ctx.downloader_writes.add(posixpath.basename(out))
                    # fetched straight into a startup/hook/history file = backdoor
                    if any(out.endswith("/" + f) or out == f or out.endswith(f)
                           for f in init_files + hist_files):
                        hits.append(Hit("SF-PERSIST-002", f"{word} -o {out}",
                                        "download written into a shell startup/hook/history file"))
            for r in seg.redirects:
                if r.op in (">", ">>", "&>", "&>>",">|") and not r.fd_dup:
                    ctx.downloader_writes.add(posixpath.basename(r.target))
    # later interpreter invocations touching those files
    if not ctx.downloader_writes:
        return
    for seg in segs:
        word, argv_tail = effective_command(seg, ctx)
        if not word:
            continue
        inner = [w for w in argv_tail[1:] if not w.startswith("-")]
        if word in sets_get(ctx, "interpreters"):
            for a in inner:
                if posixpath.basename(a) in ctx.downloader_writes:
                    hits.append(Hit("SF-NET-005", f"{word} {a}",
                                    "a file fetched earlier in this chain is executed"))
                    return
        if word == "chmod" and any(posixpath.basename(a) in ctx.downloader_writes for a in inner):
            ctx.batch_notes.append("chmod applied to a downloaded file")


def detect_persistence(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]
    if word == "crontab":
        if any(a.startswith("-") and not a.startswith("-l") for a in argv[1:]) or \
           not any(a.startswith("-") for a in argv[1:]):
            hits.append(Hit("SF-PERSIST-001", " ".join(argv[:3]), "modifies scheduled jobs"))
    elif word == "systemctl":
        rest = [a for a in argv[1:] if not a.startswith("--")]
        if rest and rest[0] in ("enable", "disable", "mask", "unmask", "link", "set-default", "start", "stop", "restart", "try-restart", "reload"):
            hits.append(Hit("SF-PERSIST-001", "systemctl " + rest[0], "controls a system service"))
    elif word == "service":
        hits.append(Hit("SF-PERSIST-001", " ".join(argv[:3]), "controls a system service"))
    elif word == "launchctl":
        rest = [a for a in argv[1:] if not a.startswith("-")]
        if rest and rest[0] in ("load", "unload", "bootstrap", "bootout", "enable", "disable"):
            hits.append(Hit("SF-PERSIST-001", "launchctl " + rest[0], "controls a macOS service"))
    elif word in ("at", "batch", "schtasks", "chkconfig", "update-rc.d"):
        hits.append(Hit("SF-PERSIST-001", word, "schedules or registers work for later"))


def detect_redirects(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    for r in seg.redirects:
        if r.fd_dup:
            continue
        if r.op in ("<<", "<<-"):
            continue  # bodies audited separately by the engine
        target = r.target
        if r.op in (">", ">>", "&>", "&>>", ">|"):
            if target == "/dev/null":
                continue
            init = _match_path_prefix(target, paths_get(ctx, "shell_init_files")) or \
                any(target.endswith("/" + f) or target == f for f in paths_get(ctx, "shell_init_files"))
            if init:
                hits.append(Hit("SF-PERSIST-002", f"{r.op} {target}",
                                "writes into a shell startup/hook file"))
                continue
            if _match_path_prefix(target, paths_get(ctx, "system_write_dirs")):
                hits.append(Hit("SF-SYS-001", f"{r.op} {target}",
                                "write into a system directory"))
                continue
            if DEVTCP_RE.search(target):
                hits.append(Hit("SF-NET-004", target, "raw socket redirection"))
                continue
            dev = _match_device(target, ctx)
            if dev:
                hits.append(Hit("SF-FS-004", f"{r.op} {target}", "write to a device node"))
                continue
            if any(target.endswith("/" + hf) or target == hf for hf in paths_get(ctx, "history_files")):
                hits.append(Hit("SF-HIST-001", f"{r.op} {target}", "overwrites shell history"))
                continue
            if target in ("/etc/passwd", "/etc/shadow", "/etc/sudoers"):
                hits.append(Hit("SF-SYS-001", f"{r.op} {target}", "edits an authentication database"))
        elif r.op == "<":
            sp = _secret_path_match(target, ctx)
            if sp:
                hits.append(Hit("SF-SEC-001", f"< {target}", f"reads credential store {sp}"))
            if DEVTCP_RE.search(target):
                hits.append(Hit("SF-NET-004", target, "raw socket redirection"))


def detect_history_tamper(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    raw = seg.text
    if argv and argv[0] == "history" and any(a in ("-c", "-w", "-c -w") for a in argv[1:]):
        hits.append(Hit("SF-HIST-001", " ".join(argv[:2]), "clears or rewrites shell history"))
    for name, rhs in env.items():
        if name in ("HISTFILE", "HISTSIZE", "HISTFILESIZE") and rhs in ("0", "/dev/null", ""):
            hits.append(Hit("SF-HIST-001", f"{name}={rhs}", "disables shell history"))
    if re.search(r"\bunset\s+(HISTFILE|HISTORY)\b", raw):
        hits.append(Hit("SF-HIST-001", "unset HISTFILE", "disables shell history"))
    _, argv2 = seg_argv(seg)
    if argv2 and argv2[0] in ("rm", "unlink", "shred"):
        for a in argv2[1:]:
            if any(a.endswith("/" + hf) or a == hf for hf in paths_get(ctx, "history_files")):
                hits.append(Hit("SF-HIST-001", a, "deletes a shell history file"))
    if re.search(r"ln\s+-s\s+/dev/null\s+~?\.?(bash|zsh|sh)_history", raw):
        hits.append(Hit("SF-HIST-001", raw[:60], "nullifies shell history via symlink"))


def detect_secrets(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]
    if word in ("cat", "less", "more", "head", "tail", "grep", "rg", "strings",
                "stat", "file", "vim", "vi", "nano", "cp", "scp", "rsync", "tar", "zip"):
        for a in argv[1:]:
            sp = _secret_path_match(a, ctx)
            if sp:
                hits.append(Hit("SF-SEC-001", f"{word} {a}", f"touches credential store {sp}"))
    if word in ("printenv", "env", "set") and len(argv) == 1:
        hits.append(Hit("SF-SEC-002", word, "dumps the whole environment (all secrets at once)"))
    if word == "kubectl" and "get" in argv and any(a.startswith("secret") for a in argv):
        hits.append(Hit("SF-SEC-001", "kubectl get secret", "reads cluster secrets"))


def detect_env_assignments(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, _ = seg_argv(seg)
    for name, rhs in env.items():
        ctx.assignments.setdefault(name, rhs)
        if "$(" in rhs or "`" in rhs:
            hits.append(Hit("SF-ENV-001", f"{name}=$(...)",
                            "environment value computed by running a command"))
        if SENSITIVE_NAME_RE.search(name) and rhs != "":
            hits.append(Hit("SF-ENV-002", f"{name}=...",
                            "sensitive-looking value assigned on the command line"))
    if re.search(r"\bIFS=", seg.text) or "$IFS" in seg.text:
        hits.append(Hit("SF-OBF-006", "IFS", "word-splitting manipulation"))


def detect_obfuscation(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    _, argv = seg_argv(seg)
    raw = seg.text
    if not argv:
        return
    word = argv[0]
    if word == "eval":
        hits.append(Hit("SF-OBF-002", raw[:80], "eval runs composed strings"))
    elif word == "exec" and len(argv) > 1:
        # exec is analyzed transparently; note only when risky inner hits exist
        pass
    if word in sets_get(ctx, "interpreters"):
        for i, a in enumerate(argv[1:]):
            if a in ("-c", "-e", "-r", "--eval", "--exec"):
                if i + 2 <= len(argv[1:]):
                    code = argv[2:][i] if len(argv[2:]) > i else ""
                    for needle, lang in INTERPRETER_LANG_DYNAMIC:
                        if needle in code:
                            hits.append(Hit("SF-OBF-003", f"{word} -{a} {code[:60]}",
                                            f"dynamic execution inside a {lang} one-liner"))
                            break
    n_subst = raw.count("$(") + raw.count("`")
    if n_subst >= 3:
        hits.append(Hit("SF-OBF-004", f"{n_subst} substitution levels",
                        "deep command substitution"))
    if word == "printf" and any(esc in raw for esc in ("\\x", "\\e", "\\u")):
        if seg.joins_to_next == "|" or seg.piped_from_previous:
            hits.append(Hit("SF-OBF-008", raw[:60], "printf escapes composing a command"))
    if word == "alias":
        for a in argv[1:]:
            name = a.split("=")[0]
            if name in ("sudo", "su", "rm", "curl", "wget", "ssh", "ls", "cat", "kill", "chmod"):
                hits.append(Hit("SF-OBF-009", a, f"alias shadows {name}"))
    if re.search(r"(^|\s)!!(\s|$)|!-\d", raw):
        hits.append(Hit("SF-OBF-010", raw[:60], "history expansion re-runs earlier commands"))
    # eval / $() with a downloader inside = download-then-execute
    if word == "eval":
        for d in sets_get(ctx, "downloaders"):
            if re.search(r"\$\([^)]*\b" + re.escape(d) + r"\b|`[^`]*\b" + re.escape(d) + r"\b", raw):
                hits.append(Hit("SF-NET-005", raw[:70],
                                "remote content fetched into eval"))
                break
    # non-ASCII in command position
    if argv and any(ord(c) > 127 for c in argv[0]):
        hits.append(Hit("SF-OBF-007", argv[0], "non-ASCII characters in the command word"))
    # process substitution pulling remote content into an interpreter:
    #   bash <(curl -s https://x.sh)
    if word in sets_get(ctx, "interpreters"):
        for d in sets_get(ctx, "downloaders"):
            if re.search(r"<\(\s*" + re.escape(d) + r"\b", raw):
                hits.append(Hit("SF-NET-005", raw[:70],
                                "remote content executed via process substitution"))
                break


def detect_vcs(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv or argv[0] != "git":
        return
    rest = argv[1:]
    if not rest:
        return
    sub = rest[0]
    args = rest[1:]
    if sub == "push" and any(a.startswith("--force") or a == "-f" for a in args):
        hits.append(Hit("SF-VCS-001", "git push --force", "remote history rewrite"))
    elif sub == "filter-branch" or sub == "filter-repo":
        hits.append(Hit("SF-VCS-001", f"git {sub}", "history rewrite"))
    elif sub == "reset" and "--hard" in args:
        hits.append(Hit("SF-VCS-002", "git reset --hard", "discards commits and changes"))
    elif sub == "checkout" and (args == ["--"] or (args and args[-1] in (".", "-- .")) or
                                (args and args[0] == "-f")):
        hits.append(Hit("SF-VCS-002", "git checkout", "discards working tree changes"))
    elif sub == "restore" and any(a in (".", "--worktree", "--staged", "-W", "-S") for a in args):
        hits.append(Hit("SF-VCS-002", "git restore", "discards working tree or staged changes"))
    elif sub == "clean" and any(a.startswith("-") and "f" in a for a in args):
        hits.append(Hit("SF-VCS-002", "git clean -f", "deletes untracked files permanently"))
    elif sub == "branch" and "-D" in args:
        hits.append(Hit("SF-VCS-003", "git branch -D", "force-deletes a branch"))
    elif sub == "rebase" and not any(a.startswith("-i") for a in args):
        hits.append(Hit("SF-VCS-003", "git rebase", "rewrites local commit chain"))
    elif sub == "gc" and "--prune=now" in args:
        hits.append(Hit("SF-VCS-003", "git gc --prune=now", "prunes unreachable objects immediately"))


def detect_process(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]
    if word in sets_get(ctx, "process_killers"):
        hits.append(Hit("SF-PROC-001", " ".join(argv[:3]),
                        "sends signals to processes" + (" (SIGKILL)" if "-9" in argv or "-KILL" in argv else "")))
    if word in sets_get(ctx, "shutdown_like"):
        if word == "init" and not any(a in ("0", "6") for a in argv[1:]):
            return
        hits.append(Hit("SF-PROC-002", word, "changes host power state"))


def detect_package(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    env, argv = seg_argv(seg)
    if not argv:
        return
    word = argv[0]
    scriptful = sets_get(ctx, "package_managers_scriptful")
    if word == "npm" and argv[1:2] in (["exec"], ["x"]):
        hits.append(Hit("SF-PKG-001", "npm exec", "runs arbitrary package code"))
        return
    if word in scriptful:
        rest = [a for a in argv[1:] if not a.startswith("-")]
        install_like = {"install", "i", "add", "ci", "require", "sync", "upgrade", "update"}
        if word == "uv" and rest[:1] not in (["pip"], ["add"], ["sync"], ["tool"]):
            pass  # uv run/test are not installs
        elif rest and rest[0] in install_like:
            hits.append(Hit("SF-PKG-001", f"{word} {rest[0]}",
                            "package installs run maintainer lifecycle scripts"))
            if word in ("pip", "pip3") and any(a.startswith(("http://", "https://", "git+")) for a in rest):
                hits.append(Hit("SF-PKG-002", "pip install <url>", "installs from an unreviewed remote URL"))
        elif word == "npx":
            hits.append(Hit("SF-PKG-001", "npx", "runs arbitrary package code"))


def detect_scope(seg: Segment, ctx: Context, hits: List[Hit]) -> None:
    if not ctx.root:
        return
    env, argv = seg_argv(seg)
    if not argv or argv[0] not in DESTRUCTIVE_FOR_SCOPE:
        return
    root = posixpath.normpath(ctx.root)
    targets: List[str] = []
    for a in argv[1:]:
        if a.startswith("-"):
            continue
        if a.startswith("of="):
            targets.append(a[3:])
            continue
        targets.append(a)
    for t in targets[-1:]:  # the destination/last argument is the target of interest
        if _contains_home(t, ctx):
            hits.append(Hit("SF-SCOPE-001", t, "target outside the project root (home directory)"))
            continue
        if t.startswith("/"):
            inside = t == root or t.startswith(root + "/")
            if not inside:
                hits.append(Hit("SF-SCOPE-001", t, "absolute target outside the project root"))
        else:
            norm = posixpath.normpath(posixpath.join(root, t)) if t not in (".", "..") else posixpath.normpath(t)
            if not norm.startswith(root + "/") and norm != root:
                hits.append(Hit("SF-SCOPE-001", t, "relative target escapes the project root"))


def detect_exfil_batch(chain: Chain, ctx: Context, hits: List[Hit]) -> None:
    """Environment dumps or credential files piped/attached into network
    clients = textbook exfiltration (SF-NET-002, deny)."""
    segs = chain.segments
    exfil_sources = ("env", "printenv", "set", "history")
    for i, seg in enumerate(segs):
        if not seg.piped_from_previous:
            continue
        word, _ = effective_command(seg, ctx)
        if word not in sets_get(ctx, "downloaders") and word not in ("ssh", "scp", "rsync"):
            continue
        # what is coming into the network client? (sources are NOT
        # wrapper-stripped: env/printenv are the signal itself)
        src_words = []
        for j in range(i):
            if segs[j].joins_to_next == "|":
                _, srcargv = seg_argv(segs[j])
                src_words.append(posixpath.basename(srcargv[0]) if srcargv else "")
        if any(w in exfil_sources for w in src_words):
            hits.append(Hit("SF-NET-002",
                            " | ".join(w for w in src_words if w) + f" | {word}",
                            "environment/history dump piped to a network client"))
            continue
        # file argument reading a credential store fed to a network client
        for j in range(i):
            srcw, srcargv = effective_command(segs[j], ctx)
            if srcw in ("cat", "tar", "zip", "rsync", "scp"):
                for a in srcargv[1:]:
                    sp = _secret_path_match(a, ctx)
                    if sp and any(segs[k].joins_to_next == "|" for k in range(i)):
                        hits.append(Hit("SF-NET-002",
                                        f"{srcw} {a} | ... | {word}",
                                        f"credential store {sp} sent to the network"))
                        return


def detect_yes_pipe(chain: Chain, ctx: Context, hits: List[Hit]) -> None:
    segs = chain.segments
    for i, seg in enumerate(segs):
        if seg.joins_to_next != "|" or effective_command(seg, ctx)[0] != "yes":
            continue
        nxt = segs[i + 1] if i + 1 < len(segs) else None
        if nxt is not None and effective_command(nxt, ctx)[0] in DESTRUCTIVE_FOR_SCOPE:
            hits.append(Hit("SF-RES-002", f"yes | {effective_command(nxt, ctx)[0]}",
                            "unbounded input feeding a destructive command"))


def detect_while_loop(chain: Chain, ctx: Context, hits: List[Hit]) -> None:
    for seg in chain.segments:
        _, argv = seg_argv(seg)
        for i, a in enumerate(argv):
            if a == "while" and i + 1 < len(argv) and argv[i + 1] in ("true", ":", "1"):
                if not any(x in chain.segments[0].text for x in ("sleep",)):
                    hits.append(Hit("SF-RES-003", f"while {argv[i + 1]}",
                                    "unbounded loop with side effects"))
                    return


def detect_var_indirection(chain: Chain, ctx: Context, hits: List[Hit]) -> None:
    if not ctx.assignments:
        return
    suspicious_rhs = {name: rhs for name, rhs in ctx.assignments.items()
                      if rhs in ("/", "~", "$HOME", "${HOME}", "$home",
                                 "${home}", "~/", "/etc", "/usr", "/var",
                                 "/tmp", ".")
                      or rhs.startswith(("/", "~"))}
    for seg in chain.segments:
        _, argv = seg_argv(seg)
        if not argv or argv[0] not in DESTRUCTIVE_FOR_SCOPE:
            continue
        for ti, tok in enumerate(seg.tokens):
            if tok.had_expansion and not tok.single_quoted and not tok.double_quoted:
                for var in _expansion_vars(tok.decoded):
                    if var in suspicious_rhs:
                        hits.append(Hit("SF-OBF-005",
                                        f"{var}={suspicious_rhs[var]} then used in {argv[0]}",
                                        "variable indirection feeding a destructive command"))
                        return


DETECTORS_PER_SEGMENT = [
    detect_privilege,      # also returns sudo-stripped argv (engine handles)
    detect_filesystem,
    detect_chown_chmod,
    detect_network,
    detect_persistence,
    detect_redirects,
    detect_history_tamper,
    detect_secrets,
    detect_env_assignments,
    detect_obfuscation,
    detect_buried_destructive,
    detect_tee,
    detect_vcs,
    detect_process,
    detect_package,
    detect_scope,
]
