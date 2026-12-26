"""Tokenizer for shell commands.

``lex`` walks the raw text once and emits positioned events
(WORD / OP / REDIR / NEWLINE) while tracking single quotes, double quotes,
backslash escapes and ``$(...)`` / ``<(...)`` / ``>(...)`` / backtick
nesting depth. ``split_chain`` assembles events into a Chain of Segments
(one process per chain link) plus redirections and heredoc bodies.

Design constraints (security-first):
- Pure analysis: never spawns processes, never touches the filesystem.
- Bounded work: caps on input length, segments, tokens, nesting depth and
  heredoc size; exceeding a cap raises LimitExceeded, which the engine
  converts into an UNKNOWN (fail-safe) verdict.
- Fail-safe parsing: unsupported syntax (subshells, function definitions,
  unbalanced quotes, unterminated heredocs) raises ParseError -> UNKNOWN,
  never a silent ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# ---------------------------------------------------------------- limits ---
MAX_CMD_CHARS = 20_000
MAX_PLAN_CHARS = 200_000
MAX_SEGMENTS = 200
MAX_TOKENS = 4_000
MAX_HEREDOC_CHARS = 50_000
MAX_SUBST_DEPTH = 8

# ------------------------------------------------------------- data types --
@dataclass
class Token:
    raw: str                    # exact source text of the word (quotes kept)
    decoded: str                # unquoted/unescaped value used for matching
    single_quoted: bool = False
    double_quoted: bool = False
    had_expansion: bool = False  # contains $ or ` (live expansion)


@dataclass
class Redirect:
    op: str                     # > >> < << <<< &> &>> >| 2> 2>> 1> 2>&1 ...
    target: str = ""            # file word / heredoc marker / "&1"-style fd
    target_quoted: bool = False
    fd_dup: bool = False


@dataclass
class Segment:
    index: int = 0
    text: str = ""              # raw source text of this segment
    tokens: List[Token] = field(default_factory=list)
    redirects: List[Redirect] = field(default_factory=list)
    joins_to_next: Optional[str] = None   # && || ; | & None
    piped_from_previous: bool = False
    backgrounded: bool = False


@dataclass
class Heredoc:
    marker: str
    body: str
    segment_index: int
    strip_tabs: bool = False


@dataclass
class Chain:
    segments: List[Segment]
    heredocs: List[Heredoc]


class LimitExceeded(Exception):
    """Input exceeds a resource cap -> engine yields UNKNOWN."""


class ParseError(Exception):
    """Command cannot be tokenized safely -> engine yields UNKNOWN."""


# ---------------------------------------------------------------- lexing ---
_OPS_SORTED = ["&&", "||", "<<<", "<<-", "<<", "&>>", "&>", ">|", ">>", ">",
               "<", "|", "&", ";"]
_SPACE = set(" \t\r\f\v")
_REDIR_PREFIX_RE = None  # set lazily to avoid module-level re compile cost
import re as _re
_REDIR_PREFIX_RE = _re.compile(r"^\d+$")


class _LexedWord:
    __slots__ = ("raw", "start", "sq", "dq")

    def __init__(self, raw: str, start: int, sq: bool, dq: bool):
        self.raw = raw
        self.start = start
        self.sq = sq
        self.dq = dq


def _decode(raw: str) -> Tuple[str, bool, bool, bool]:
    """Return (decoded, single_quoted, double_quoted, had_expansion)."""
    single = double = False
    had_exp = "`" in raw or "$" in raw
    out: List[str] = []
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch == "'" and not double:
            single = True
            i += 1
            continue
        if ch == '"' and not single:
            double = True
            i += 1
            continue
        if ch == "\\" and not single and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in ('"', "\\", "$", "`"):
                out.append(nxt)
                i += 2
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), single, double, had_exp


def _read_marker(text: str, j: int) -> Tuple[str, int]:
    n = len(text)
    chars: List[str] = []
    if j < n and text[j] in "'\"":
        q = text[j]
        j += 1
        while j < n and text[j] != q:
            chars.append(text[j])
            j += 1
        return "".join(chars), j + 1, True
    while j < n and text[j] not in " \t\n":
        chars.append(text[j])
        j += 1
    return "".join(chars), j, False


def _read_redirect_target(text: str, j: int) -> Tuple[str, int, bool, bool]:
    """Read the word after a redirect operator. Returns (target, next_pos,
    quoted, fd_dup). Handles &1 / &- fd duplication."""
    n = len(text)
    while j < n and text[j] in " \t":
        j += 1
    if j < n and text[j] == "&":
        # fd duplication like 2>&1, >&-, >&2
        k = j + 1
        while k < n and (text[k].isdigit() or text[k] == "-"):
            k += 1
        return text[j:k], k, False, True
    if j < n and text[j] in "'\"":
        q = text[j]
        k = j + 1
        chars: List[str] = []
        while k < n and text[k] != q:
            if text[k] == "\\" and q == '"' and k + 1 < n and text[k + 1] in ('"', "\\", "$", "`"):
                chars.append(text[k + 1])
                k += 2
                continue
            chars.append(text[k])
            k += 1
        return "".join(chars), k + 1, True, False
    chars = []
    while j < n and text[j] not in " \t\n;|&<>)":
        if text[j] == "\\" and j + 1 < n:
            chars.append(text[j + 1])
            j += 2
            continue
        chars.append(text[j])
        j += 1
    return "".join(chars), j, False, False


def lex(text: str) -> List[Tuple[str, object, int, int]]:
    """Lex raw command text into positioned (kind, value, start, end) events."""
    if len(text) > MAX_CMD_CHARS:
        raise LimitExceeded(f"command exceeds {MAX_CMD_CHARS} characters")
    if "\x00" in text:
        raise ParseError("control character NUL in input")

    events: List[Tuple[str, object, int, int]] = []
    pending_heredocs: List[dict] = []
    seg_events = 0   # number of OP/NEWLINE events = current segment index
    word: List[str] = []
    word_start = -1
    word_sq = word_dq = False
    quote: Optional[str] = None
    depth = 0
    i, n = 0, len(text)
    event_count = 0

    def flush_word(end_pos: int) -> None:
        nonlocal word, word_start, word_sq, word_dq, event_count
        if not word:
            return
        raw = "".join(word)
        event_count += 1
        if event_count > MAX_TOKENS:
            raise LimitExceeded(f"more than {MAX_TOKENS} lexer events")
        decoded, sq, dq, exp = _decode(raw)
        events.append(("WORD",
                       Token(raw=raw, decoded=decoded, single_quoted=sq,
                             double_quoted=dq, had_expansion=exp),
                       word_start, end_pos))
        word, word_start, word_sq, word_dq = [], -1, False, False

    while i < n:
        ch = text[i]

        if quote == "'":
            if ch == "'":
                quote = None
            word.append(ch)
            i += 1
            continue

        if quote == '"':
            if ch == '"':
                quote = None
                word.append(ch)
                i += 1
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "$", "`"):
                word.append(text[i:i + 2])
                i += 2
                continue
            word.append(ch)
            i += 1
            continue

        # ---------------- top level ----------------
        if ch in "'\"":
            if word_start < 0:
                word_start = i
            quote = ch
            if ch == "'":
                word_sq = True
            else:
                word_dq = True
            word.append(ch)
            i += 1
            continue
        if ch == "\\":
            if word_start < 0:
                word_start = i
            if i + 1 < n:
                if text[i + 1] == "\n":
                    flush_word(i)          # line continuation = whitespace
                    i += 2
                    continue
                word.append(text[i:i + 2])
                i += 2
                continue
            word.append(ch)
            i += 1
            continue
        if ch == "$" and text.startswith("$(", i):
            depth += 1
            if depth > MAX_SUBST_DEPTH:
                raise LimitExceeded("substitution nesting too deep")
            if word_start < 0:
                word_start = i
            word.append("$(")
            i += 2
            continue
        if text.startswith("<(", i) or text.startswith(">(", i):
            depth += 1
            if depth > MAX_SUBST_DEPTH:
                raise LimitExceeded("process substitution too deep")
            if word_start < 0:
                word_start = i
            word.append(text[i:i + 2])
            i += 2
            continue
        if ch == "`":
            depth += 1
            if depth > MAX_SUBST_DEPTH:
                raise LimitExceeded("substitution nesting too deep")
            if word_start < 0:
                word_start = i
            word.append("`")
            i += 1
            continue
        if ch == ")" and depth > 0:
            depth -= 1
            word.append(")")
            i += 1
            continue
        if ch in _SPACE:
            flush_word(i)
            i += 1
            continue

        # operators (only at depth 0, outside quotes)
        if depth == 0:
            op = None
            for cand in _OPS_SORTED:
                if text.startswith(cand, i):
                    op = cand
                    break
            if op is None and ch == "\n":
                flush_word(i)
                events.append(("NEWLINE", None, i, i + 1))
                event_count += 1
                seg_events += 1
                if event_count > MAX_TOKENS:
                    raise LimitExceeded(f"more than {MAX_TOKENS} lexer events")
                i += 1
                # heredoc bodies declared on the line just ended are data,
                # not commands: consume them and continue after the marker
                if pending_heredocs:
                    i = _consume_heredoc_bodies(text, i, pending_heredocs,
                                                events)
                continue
            if op is not None:
                # an fd prefix like "2" of "2>" may still be open
                open_word_raw = "".join(word) if word else ""
                flush_word(i)
                if op in ("&&", "||", ";", "|", "&"):
                    events.append(("OP", op, i, i + len(op)))
                    event_count += 1
                    seg_events += 1
                    i += len(op)
                    continue
                if op in ("<<", "<<-"):
                    marker, j, mquoted = _read_marker(text, i + len(op))
                    if not marker:
                        raise ParseError("heredoc marker missing")
                    events.append(("REDIR", Redirect(op=op, target=marker,
                                                     target_quoted=mquoted), i, j))
                    event_count += 1
                    pending_heredocs.append(
                        {"marker": marker, "strip_tabs": op == "<<-",
                         "decl_seg": seg_events})
                    i = j
                    continue
                if op == "<<<":
                    target, j, tq, fddup = _read_redirect_target(text, i + 3)
                    events.append(("REDIR", Redirect(op="<<<", target=target,
                                                     target_quoted=tq), i, j))
                    event_count += 1
                    i = j
                    continue
                # > >> < &> &>> >|  — support fd prefixes (2>, 2>>, 1>)
                fd_prefix = ""
                if open_word_raw and _REDIR_PREFIX_RE.match(open_word_raw):
                    fd_prefix = open_word_raw
                full_op = fd_prefix + op
                target, j, tq, fddup = _read_redirect_target(text, i + len(op))
                if not target:
                    raise ParseError(f"redirection target missing for {full_op!r}")
                events.append(("REDIR", Redirect(op=full_op, target=target,
                                                 target_quoted=tq, fd_dup=fddup),
                               i, j))
                event_count += 1
                i = j
                continue
            if ch in "()":
                raise ParseError(
                    "subshell / function syntax not supported by this auditor")
        # plain word character
        if word_start < 0:
            word_start = i
        word.append(ch)
        i += 1

    if quote is not None:
        raise ParseError("unbalanced quotes")
    if depth != 0:
        raise ParseError("unbalanced command substitution")
    flush_word(n)
    if pending_heredocs:
        raise ParseError("unterminated heredoc (no body before end of input)")
    return events


def _consume_heredoc_bodies(text: str, pos: int, pending: List[dict],
                            events) -> int:
    """Consume the heredoc bodies pending from the line that just ended.
    Emits one HEREDOC event per body; returns the position after the last
    terminator line. Raises ParseError if a marker never appears."""
    cur = pos
    for item in pending:
        body, next_pos = _extract_heredoc_body(text, cur, item["marker"],
                                               item["strip_tabs"])
        if body is None:
            raise ParseError(
                f"unterminated heredoc {item['marker']!r}")
        if len(body) > MAX_HEREDOC_CHARS:
            raise LimitExceeded("heredoc body too large")
        events.append(("HEREDOC", {"marker": item["marker"],
                                   "body": body,
                                   "strip_tabs": item["strip_tabs"],
                                   "decl_seg": item["decl_seg"]},
                       cur, next_pos))
        cur = next_pos
    pending.clear()
    return cur


# ------------------------------------------------------------ assembling ---

def split_chain(text: str) -> Chain:
    """Assemble lexer events into a Chain (segments + heredoc bodies)."""
    events = lex(text)
    segments: List[Segment] = []
    heredocs: List[Heredoc] = []

    cur = Segment(index=0)
    seg_start = 0

    def close_segment(joins: Optional[str], op_start: int, op_end: int) -> None:
        nonlocal cur, seg_start
        if not cur.tokens and not cur.redirects:
            raise ParseError(f"empty segment before operator {joins!r}")
        cur.text = text[seg_start:op_start].strip()
        cur.joins_to_next = joins
        cur.backgrounded = joins == "&"
        cur.piped_from_previous = joins == "|" and bool(segments)
        segments.append(cur)
        if len(segments) > MAX_SEGMENTS:
            raise LimitExceeded(f"more than {MAX_SEGMENTS} chained segments")
        cur = Segment(index=len(segments))
        cur.piped_from_previous = joins == "|"
        seg_start = op_end

    for kind, value, start, end in events:
        if kind == "WORD":
            tok: Token = value
            cur.tokens.append(tok)
            if len(cur.tokens) > MAX_TOKENS:
                raise LimitExceeded("too many words in one segment")
        elif kind == "REDIR":
            cur.redirects.append(value)
        elif kind == "HEREDOC":
            heredocs.append(Heredoc(marker=value["marker"],
                                    body=value["body"],
                                    segment_index=value["decl_seg"],
                                    strip_tabs=value["strip_tabs"]))
        elif kind == "OP":
            close_segment(value, start, end)
        elif kind == "NEWLINE":
            if cur.tokens or cur.redirects:
                cur.text = text[seg_start:start].strip()
                segments.append(cur)
                if len(segments) > MAX_SEGMENTS:
                    raise LimitExceeded(f"more than {MAX_SEGMENTS} chained segments")
                cur = Segment(index=len(segments))
            seg_start = end

    if cur.tokens or cur.redirects:
        cur.text = text[seg_start:].strip()
        segments.append(cur)
    if len(segments) > MAX_SEGMENTS:
        raise LimitExceeded(f"more than {MAX_SEGMENTS} chained segments")

    return Chain(segments=segments, heredocs=heredocs)


def _extract_heredoc_body(text: str, from_pos: int, marker: str,
                          strip_tabs: bool) -> Tuple[Optional[str], int]:
    """Heredoc body: the lines starting at from_pos (which is already the
    position after the command line's newline) until the marker line.
    With strip_tabs (<<-), leading TAB characters are removed from each
    body line, matching bash behavior.
    Returns (body, position_after_terminator) or (None, from_pos)."""
    n = len(text)
    i = from_pos
    if i >= n:
        return None, from_pos
    lines: List[str] = []
    total = 0
    while i <= n:
        j = text.find("\n", i)
        line = text[i:] if j == -1 else text[i:j]
        total += len(line) + 1
        if total > MAX_HEREDOC_CHARS:
            return None, from_pos
        cmp_line = line.lstrip("\t") if strip_tabs else line
        if cmp_line == marker:
            return "\n".join(lines), (n if j == -1 else j + 1)
        lines.append(cmp_line)
        if j == -1:
            break
        i = j + 1
    return None, from_pos
