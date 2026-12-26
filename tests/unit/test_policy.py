"""Policy loading, merging and lint tests."""
import json

import pytest

from cmdbouncer.policy import (PolicyError, default_policy_path, load_policy,
                               policy_stats)


def test_default_policy_loads():
    p = load_policy()
    assert p["policy_version"] == "2026.12.0"
    stats = policy_stats(p)
    assert stats["total_rules"] >= 50
    assert stats["categories"] >= 15


def test_every_rule_has_required_fields():
    p = load_policy()
    for r in p["rules"] + p["regex_rules"]:
        assert r["id"].startswith("SF-")
        assert r["verdict"] in ("allow", "confirm", "unknown", "deny")
        assert isinstance(r["category"], str) and r["category"]
        assert len(r["explanation"]) > 20


def test_no_duplicate_rule_ids():
    p = load_policy()
    ids = [r["id"] for r in p["rules"] + p["regex_rules"]]
    assert len(ids) == len(set(ids))


def test_user_override_changes_verdict(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({
        "verdict_overrides": {"SF-NET-003": "deny"},
    }))
    p = load_policy(str(user))
    assert p["verdict_overrides"]["SF-NET-003"] == "deny"


def test_user_set_replaces_list(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"sets": {"interpreters": ["mysh"]}}))
    p = load_policy(str(user))
    assert p["sets"]["interpreters"] == ["mysh"]


def test_override_unknown_rule_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"verdict_overrides": {"SF-NOPE-001": "deny"}}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_invalid_verdict_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"verdict_overrides": {"SF-NET-003": "execute"}}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_malformed_json_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text("{not json")
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_missing_policy_file_rejected(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(str(tmp_path / "does-not-exist.json"))


def test_unknown_rule_field_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"rules": [{"id": "SF-FS-001", "hax": True}]}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_malicious_regex_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"regex_rules": [{
        "id": "SF-X-001", "category": "test", "verdict": "confirm",
        "explanation": "x",
        "pattern": "(a+)+$",  # catastrophic backtracking shape
    }]}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_overlong_regex_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"regex_rules": [{
        "id": "SF-X-002", "category": "test", "verdict": "confirm",
        "explanation": "x", "pattern": "a" * 600,
    }]}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_too_many_regex_rules_rejected(tmp_path):
    rules = [{"id": f"SF-X-{i:03d}", "category": "t", "verdict": "confirm",
              "explanation": "x", "pattern": "abc"} for i in range(201)]
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"regex_rules": rules}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_non_string_list_entry_rejected(tmp_path):
    user = tmp_path / "user.json"
    user.write_text(json.dumps({"sets": {"interpreters": [1, 2]}}))
    with pytest.raises(PolicyError):
        load_policy(str(user))


def test_default_policy_path_exists():
    assert default_policy_path().exists()
