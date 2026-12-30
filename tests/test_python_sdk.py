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


def test_python_v02_diff_classify_shadowed_scp_k8s_and_prover():
    old_iam = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "R", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::prod/*"},
        ],
    })
    wide_iam = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "RW", "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::prod/*"},
        ],
    })
    rep = spe.diff_classify(old_iam, wide_iam, dialect="iam")
    assert rep["classification"] == "widened"
    assert rep["widened_witness"]["action"] == "s3:putobject"
    assert rep["narrowed_witness"] is None

    dup_iam = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Keep", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::x/*"},
            {"Sid": "Dup", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::x/*"},
        ],
    })
    sh_json = spe.detect_shadowed_rules(dup_iam, dialect="iam", format="json")
    assert sh_json["dead_count"] == 1
    assert sh_json["diagnostics"][0]["sarif_rule_id"] == "POL104"
    assert sh_json["diagnostics"][0]["shadowed_by"] == ["Keep"]

    sh_sarif = spe.detect_shadowed_rules(dup_iam, dialect="iam", format="sarif", artifact_uri="my policy.json")
    assert sh_sarif["version"] == "2.1.0"
    assert sh_sarif["runs"][0]["results"][0]["ruleId"] == "POL104"
    assert sh_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "my%20policy.json"

    scp_full = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Full", "Effect": "Allow", "Action": "*", "Resource": "*"}],
    })
    scp_deny_s3 = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "DenyS3", "Effect": "Deny", "Action": "s3:*", "Resource": "*"}],
    })

    # Both list[str] and list[list[str]] shapes supported
    scp_res = spe.check_scp([scp_full], old_iam, [[scp_full, scp_deny_s3]])
    assert scp_res["classification"] == "narrowed"
    assert scp_res["narrowed_witness"] is not None

    scp_sh = spe.shadowed_scp([[scp_full, scp_deny_s3]], old_iam, format="json")
    assert scp_sh["dead_count"] == 1
    assert scp_sh["diagnostics"][0]["shadowed_by"] == ["scp[0][1]:DenyS3"]

    scp_sh_sarif = spe.shadowed_scp([scp_full], old_iam, format="sarif", artifact_uri="org/scp.json")
    assert scp_sh_sarif["version"] == "2.1.0"
    assert scp_sh_sarif["runs"][0]["results"] == []

    role_old = json.dumps({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "r", "namespace": "prod"},
        "rules": [{"apiGroups": [""], "resources": ["pods/*"], "verbs": ["create"]}],
    })
    role_new = json.dumps({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "r", "namespace": "prod"},
        "rules": [{"apiGroups": [""], "resources": ["pods/*", "pods/exec"], "verbs": ["create"]}],
    })
    k8s_res = spe.check_k8s(role_old, role_new, kind="auto")
    assert k8s_res["classification"] == "widened"
    assert k8s_res["widened_witness"]["resource"] == "pods/exec"

    np_old = json.dumps({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "np", "namespace": "prod"},
        "spec": {"podSelector": {"matchLabels": {"app": "api"}}, "policyTypes": ["Ingress"], "ingress": []},
    })
    np_eq = json.dumps({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "np", "namespace": "prod"},
        "spec": {"podSelector": {"matchLabels": {"app": "api"}}, "ingress": [], "egress": []},
    })
    assert spe.check_k8s(np_old, np_eq)["classification"] == "equivalent"

    np_eg_pods = json.dumps({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "api", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"namespaceSelector": {}}]}],
        },
    })
    np_eg_any = json.dumps({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "api", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{}],
        },
    })
    eg_delta = spe.check_k8s(np_eg_pods, np_eg_any)
    assert eg_delta["classification"] == "widened"
    assert "k8s:peer_ns_label/kubernetes.io/metadata.name" not in eg_delta["widened_witness"]["context"]

    np_v6_only = json.dumps({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "api", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "::/0"}}]}],
        },
    })
    np_dual_stack = json.dumps({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "api", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "::/0"}}, {"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
        },
    })
    v4_added = spe.check_k8s(np_v6_only, np_dual_stack)
    assert v4_added["classification"] == "widened"
    assert "." in v4_added["widened_witness"]["source_ip"]
    v4_removed = spe.check_k8s(np_dual_stack, np_v6_only)
    assert v4_removed["classification"] == "narrowed"
    assert "." in v4_removed["narrowed_witness"]["source_ip"]

    # Warm PolicyProver exposes all v0.2 methods + audit_policy
    prover = spe.PolicyProver()
    assert prover.diff_classify(old_iam, wide_iam, dialect="iam")["classification"] == "widened"
    assert len(prover.audit_policy(dup_iam, dialect="iam")) == 0
    assert prover.detect_shadowed_rules(dup_iam, dialect="iam")["dead_count"] == 1
    assert prover.check_scp([scp_full], old_iam, [[scp_full, scp_deny_s3]])["classification"] == "narrowed"
    assert prover.shadowed_scp([[scp_full, scp_deny_s3]], old_iam)["dead_count"] == 1
    assert prover.check_k8s(role_old, role_new)["classification"] == "widened"

    # Fail-closed ValueError checks
    with pytest.raises(ValueError):
        spe.detect_shadowed_rules(dup_iam, dialect="iam", format="xml")
    with pytest.raises(ValueError):
        spe.check_scp(scp_full, old_iam, [scp_full])  # bare str instead of list
    with pytest.raises(ValueError):
        spe.check_scp([[]], old_iam, [scp_full])  # empty inner layer
    with pytest.raises(ValueError):
        spe.check_k8s(role_old, np_old, kind="auto")  # kind mismatch
    with pytest.raises(ValueError):
        spe.check_k8s(role_old, role_new, kind="bogus")
    with pytest.raises(ValueError):
        spe.diff_classify(old_iam, wide_iam, dialect="bogus")
