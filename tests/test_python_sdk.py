import json
import pytest
import smt_policy_equiv as spe


def test_python_diff_policies_iam_equivalent_and_escalation():
    old = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowRead", "Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::prod/*"},
            {"Sid": "DenySecret", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::prod/secret/*"},
        ],
    })
    new_equiv = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowRead", "Effect": "Allow", "Action": ["S3:get*"], "Resource": "arn:aws:s3:::prod/*"},
            {"Sid": "DenySecret", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::prod/secret/*"},
        ],
    })
    assert spe.diff_policies(old, new_equiv, dialect="iam") == {"status": "equivalent"}

    new_bug = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowNotSecret", "Effect": "Allow", "Action": "s3:Get*", "NotResource": "arn:aws:s3:::prod/secret/*"},
        ],
    })
    verdict = spe.diff_policies(old, new_bug, dialect="iam")
    assert verdict["status"] == "non_equivalent"
    esc = verdict["escalation"]
    assert esc is not None
    assert esc["old_decision"]["allowed"] is False
    assert esc["new_decision"]["allowed"] is True


def test_python_subsumes_audit_emit_and_errors():
    c1 = json.dumps({
        "mode": "first_match",
        "default_action": "deny",
        "rules": [{"id": "a", "action": "allow", "cidr": "192.0.2.0/25", "port": 443, "proto": "tcp"}],
    })
    c2 = json.dumps({
        "mode": "first_match",
        "default_action": "deny",
        "rules": [{"id": "b", "action": "allow", "cidr": "192.0.2.0/24", "port": 443, "proto": "tcp"}],
    })
    assert spe.check_subsumes(c1, c2, dialect="cidr") == {"status": "subsumes"}
    ns = spe.check_subsumes(c2, c1, dialect="cidr")
    assert ns["status"] == "not_subsumed"
    assert ns["counterexample"]["dst_port"] == 443

    envoy_shadow = json.dumps({
        "action": "ALLOW",
        "policies": {
            "empty": {
                "permissions": [{"and_rules": {"rules": [
                    {"url_path": {"path": {"exact": "/a"}}},
                    {"url_path": {"path": {"exact": "/b"}}},
                ]}}],
                "principals": [{"any": True}],
            }
        },
    })
    findings = spe.audit_policy(envoy_shadow, dialect="envoy")
    assert len(findings) == 1
    assert findings[0]["kind"] == "unreachable"

    smt = spe.emit_smtlib2(c1, c2, dialect="cidr")
    assert "(check-sat)" in smt

    with pytest.raises(ValueError):
        spe.diff_policies(c1, c2, dialect="unknown")

    bad_iam = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::${aws:username}/*"}]})
    with pytest.raises(ValueError):
        spe.audit_policy(bad_iam, dialect="iam")
