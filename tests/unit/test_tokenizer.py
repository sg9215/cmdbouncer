"""Tokenizer unit tests: quoting, chains, redirects, heredocs, limits."""
import pytest

from cmdbouncer.tokenizer import LimitExceeded, ParseError, split_chain, MAX_CMD_CHARS


def segs(text):
    return split_chain(text).segments


def decoded(text):
    return [[t.decoded for t in s.tokens] for s in segs(text)]


def test_single_command():
    assert decoded("ls -la /tmp") == [["ls", "-la", "/tmp"]]


def test_and_chain():
    c = split_chain("mkdir build && cd build && make")
    assert len(c.segments) == 3
    assert c.segments[0].joins_to_next == "&&"
    assert c.segments[2].joins_to_next is None


def test_semicolon_and_pipe_and_bg():
    c = split_chain("a; b | c & d")
    assert len(c.segments) == 4
    assert [s.joins_to_next for s in c.segments] == [";", "|", "&", None]
    assert c.segments[1].piped_from_previous
    assert c.segments[2].backgrounded


def test_newline_is_a_separator():
    assert len(segs("echo one\necho two")) == 2


def test_quotes_keep_words_together():
    assert decoded('echo "hello   world" and \'a b\'') == [
        ["echo", "hello   world", "and", "a b"]]


def test_quoted_operators_are_not_operators():
    assert len(segs('echo "a && b"')) == 1


def test_backslash_escape_in_word():
    assert decoded(r"echo a\ b") == [["echo", "a b"]]


def test_line_continuation_joins():
    assert decoded("echo one \\\n two") == [["echo", "one", "two"]]


def test_unbalanced_substitution_raises():
    with pytest.raises(ParseError):
        split_chain("echo $(")


def test_expansion_flags():
    c = split_chain("echo $HOME")
    assert c.segments[0].tokens[1].had_expansion
    c2 = split_chain("echo literal")
    assert not c2.segments[0].tokens[1].had_expansion


def test_redirect_capture():
    c = split_chain("echo hi > out.txt")
    r = c.segments[0].redirects
    assert len(r) == 1
    assert r[0].op == ">" and r[0].target == "out.txt"


def test_append_and_stderr_redirects():
    c = split_chain("make 2> err.log")
    assert c.segments[0].redirects[0].op == "2>"
    c2 = split_chain("echo x >> log")
    assert c2.segments[0].redirects[0].op == ">>"


def test_fd_dup_is_not_a_file_target():
    c = split_chain("cmd 2>&1 > file")
    assert c.segments[0].redirects[0].fd_dup is True
    assert c.segments[0].redirects[1].target == "file"


def test_heredoc_basic():
    c = split_chain("cat > f <<EOF\nline one\nline two\nEOF")
    assert len(c.heredocs) == 1
    assert c.heredocs[0].body == "line one\nline two"


def test_heredoc_strip_tabs():
    c = split_chain("cat <<-EOF\n\tindented\nEOF")
    assert c.heredocs[0].body == "indented"
    assert c.heredocs[0].strip_tabs


def test_heredoc_two_on_one_line():
    c = split_chain("paste <<A <<B\n1\nA\n2\nB")
    assert [h.marker for h in c.heredocs] == ["A", "B"]
    assert c.heredocs[0].body == "1"
    assert c.heredocs[1].body == "2"


def test_unterminated_heredoc_raises():
    with pytest.raises(ParseError):
        split_chain("cat <<EOF\nno terminator")


def test_unbalanced_quotes_raise():
    with pytest.raises(ParseError):
        split_chain('echo "unterminated')
    with pytest.raises(ParseError):
        split_chain("echo 'unterminated")


def test_subshell_syntax_raises():
    with pytest.raises(ParseError):
        split_chain("(cd /tmp && rm -rf x)")


def test_nul_raises():
    with pytest.raises(ParseError):
        split_chain("echo \x00")


def test_overlong_input_raises():
    with pytest.raises(LimitExceeded):
        split_chain("ls " + "x" * (MAX_CMD_CHARS + 1))


def test_too_many_segments_raise():
    with pytest.raises(LimitExceeded):
        split_chain(";".join(["echo x"] * 201))


def test_deep_substitution_raises():
    with pytest.raises(LimitExceeded):
        split_chain("echo " + "$(" * 12 + "hi" + ")" * 12)


def test_empty_segment_before_operator_raises():
    with pytest.raises(ParseError):
        split_chain("echo a ; ; echo b")


def test_env_prefix_and_command():
    from cmdbouncer.detectors import seg_argv
    c = split_chain("FOO=bar PATH=/bin ls")
    env, argv = seg_argv(c.segments[0])
    assert env == {"FOO": "bar", "PATH": "/bin"}
    assert argv == ["ls"]


def test_quoted_assign_is_an_argument():
    from cmdbouncer.detectors import seg_argv
    c = split_chain('echo "FOO=bar"')
    env, argv = seg_argv(c.segments[0])
    assert env == {}
    assert argv == ["echo", "FOO=bar"]


def test_process_substitution_depth_tracked():
    c = split_chain("diff <(ls a) <(ls b)")
    assert len(c.segments) == 1
    assert len(c.segments[0].tokens) == 5


def test_here_string_captured():
    c = split_chain("jq . <<< '{\"a\": 1}'")
    r = c.segments[0].redirects
    assert r[0].op == "<<<"
    assert r[0].target == '{"a": 1}'


def test_segment_text_slicing_matches_input():
    text = "echo one && echo two | cat"
    c = split_chain(text)
    assert c.segments[0].text == "echo one"
    assert c.segments[1].text == "echo two"
    assert c.segments[2].text == "cat"
