use std::fs;
use std::process::Command;

use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_policy-prove")
}

fn write_tmp(name: &str, content: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("policy-prove-cli-tests");
    fs::create_dir_all(&dir).expect("mkdir");
    let p = dir.join(name);
    fs::write(&p, content).expect("write");
    p
}

#[test]
fn cli_diff_equivalent_and_non_equivalent_sarif_json_text() {
    let old = write_tmp(
        "old.json",
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowRead","Effect":"Allow","Action":"s3:get*","Resource":"arn:aws:s3:::prod/*"},
            {"Sid":"DenySecret","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::prod/secret/*"}
        ]}"#,
    );
    let equiv = write_tmp(
        "equiv.json",
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowRead","Effect":"Allow","Action":"S3:GET*","Resource":"arn:aws:s3:::prod/*"},
            {"Sid":"DenySecret","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::prod/secret/*"}
        ]}"#,
    );
    let bug = write_tmp(
        "bug.json",
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowRead","Effect":"Allow","Action":"s3:Get*","NotResource":"arn:aws:s3:::prod/secret/*"}
        ]}"#,
    );

    let out_eq = Command::new(bin())
        .args([
            "diff",
            "--dialect",
            "iam",
            old.to_str().unwrap(),
            equiv.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run diff equiv");
    assert_eq!(out_eq.status.code(), Some(0));
    let j: Value = serde_json::from_slice(&out_eq.stdout).expect("json");
    assert_eq!(j["status"], "equivalent");

    let out_sarif = Command::new(bin())
        .args([
            "diff",
            "--dialect",
            "iam",
            old.to_str().unwrap(),
            bug.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run diff sarif");
    assert_eq!(out_sarif.status.code(), Some(1));
    let s: Value = serde_json::from_slice(&out_sarif.stdout).expect("sarif json");
    assert_eq!(s["version"], "2.1.0");
    let results = s["runs"][0]["results"].as_array().expect("results array");
    assert!(results.iter().any(|r| r["ruleId"] == "POL001"));
    let diff_rule_ids: Vec<&str> = s["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(diff_rule_ids, vec!["POL001", "POL002", "POL003"]);
}

#[test]
fn cli_subsumes_audit_emit_smt2_and_parse_error_exit_2() {
    let cand = write_tmp(
        "cand.json",
        r#"{"mode":"first_match","default_action":"deny","rules":[
            {"id":"r1","action":"allow","cidr":"192.0.2.0/25","port":443,"proto":"tcp"}
        ]}"#,
    );
    let bound = write_tmp(
        "bound.json",
        r#"{"mode":"first_match","default_action":"deny","rules":[
            {"id":"r1","action":"allow","cidr":"192.0.2.0/24","port":443,"proto":"tcp"}
        ]}"#,
    );
    let out_sub = Command::new(bin())
        .args([
            "subsumes",
            "--dialect",
            "cidr",
            cand.to_str().unwrap(),
            bound.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run subsumes");
    assert_eq!(out_sub.status.code(), Some(0));

    let shadowed = write_tmp(
        "shadowed.json",
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"DeadAllow","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::x/*"},
            {"Sid":"BlockAll","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::x/*"}
        ]}"#,
    );
    let out_audit = Command::new(bin())
        .args([
            "audit",
            "--dialect",
            "iam",
            shadowed.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run audit");
    assert_eq!(out_audit.status.code(), Some(1));
    let findings: Value = serde_json::from_slice(&out_audit.stdout).expect("audit json");
    assert_eq!(findings[0]["statement_id"], "DeadAllow");

    let out_smt = Command::new(bin())
        .args([
            "emit-smt2",
            "--dialect",
            "cidr",
            cand.to_str().unwrap(),
            bound.to_str().unwrap(),
        ])
        .output()
        .expect("run emit-smt2");
    assert_eq!(out_smt.status.code(), Some(0));
    let smt_txt = String::from_utf8_lossy(&out_smt.stdout);
    assert!(smt_txt.contains("(check-sat)"));

    let bad = write_tmp(
        "bad.json",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::${aws:username}/*"}]}"#,
    );
    let out_bad = Command::new(bin())
        .args(["audit", "--dialect", "iam", bad.to_str().unwrap()])
        .output()
        .expect("run bad");
    assert_eq!(out_bad.status.code(), Some(2));
}

#[test]
fn cli_v02_diff_classify_shadowed_check_scp_and_check_k8s() {
    // 1. diff-classify (Equivalent -> 0, Widened -> 1, JSON/SARIF/text)
    let iam_old = write_tmp(
        "dc_old.json",
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::prod/*"}]}"#,
    );
    let iam_eq = write_tmp(
        "dc_eq.json",
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":"S3:getObject","Resource":"arn:aws:s3:::prod/*"}]}"#,
    );
    let iam_wide = write_tmp(
        "dc_wide.json",
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"RW","Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::prod/*"}]}"#,
    );

    let out_dc_eq = Command::new(bin())
        .args([
            "diff-classify",
            "--dialect",
            "iam",
            iam_old.to_str().unwrap(),
            iam_eq.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run diff-classify eq");
    assert_eq!(out_dc_eq.status.code(), Some(0));
    let j_eq: Value = serde_json::from_slice(&out_dc_eq.stdout).expect("json");
    assert_eq!(j_eq["classification"], "equivalent");

    let out_dc_wide = Command::new(bin())
        .args([
            "diff-classify",
            "--dialect",
            "iam",
            iam_old.to_str().unwrap(),
            iam_wide.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run diff-classify wide sarif");
    assert_eq!(out_dc_wide.status.code(), Some(1));
    let s_wide: Value = serde_json::from_slice(&out_dc_wide.stdout).expect("sarif");
    assert_eq!(s_wide["runs"][0]["results"][0]["ruleId"], "POL001");
    assert_eq!(
        s_wide["runs"][0]["results"][0]["properties"]["classification"],
        "widened"
    );

    let out_dc_txt = Command::new(bin())
        .args([
            "diff-classify",
            "--dialect",
            "iam",
            iam_old.to_str().unwrap(),
            iam_wide.to_str().unwrap(),
            "--format",
            "text",
        ])
        .output()
        .expect("run diff-classify text");
    assert_eq!(out_dc_txt.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_dc_txt.stdout).contains("WIDENED"));

    // 2. shadowed (clean -> 0, findings -> 1 with POL101..POL106 SARIF)
    let out_clean = Command::new(bin())
        .args([
            "shadowed",
            "--dialect",
            "iam",
            iam_old.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run shadowed clean");
    assert_eq!(out_clean.status.code(), Some(0));
    let j_clean: Value = serde_json::from_slice(&out_clean.stdout).expect("json");
    assert_eq!(j_clean["dead_count"], 0);

    let iam_dup = write_tmp(
        "shadow_dup.json",
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::x/*"},
            {"Sid":"B","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::x/*"}
        ]}"#,
    );
    let out_sh_sarif = Command::new(bin())
        .args([
            "shadowed",
            "--dialect",
            "iam",
            iam_dup.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run shadowed sarif");
    assert_eq!(out_sh_sarif.status.code(), Some(1));
    let s_sh: Value = serde_json::from_slice(&out_sh_sarif.stdout).expect("sarif");
    assert_eq!(s_sh["runs"][0]["results"][0]["ruleId"], "POL104");
    assert_eq!(
        s_sh["runs"][0]["results"][0]["properties"]["shadowed_by"],
        serde_json::json!(["A"])
    );

    // 3. check-scp (multi-SCP comma-separated layer + multi-layer + --shadowed + invalid flags -> 2)
    let scp_full = write_tmp(
        "scp_full.json",
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"Full","Effect":"Allow","Action":"*","Resource":"*"}]}"#,
    );
    let scp_deny_s3 = write_tmp(
        "scp_deny_s3.json",
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"DenyS3","Effect":"Deny","Action":"s3:*","Resource":"*"}]}"#,
    );
    let multi_layer = format!(
        "{},{}",
        scp_full.to_str().unwrap(),
        scp_deny_s3.to_str().unwrap()
    );

    let out_scp_diff = Command::new(bin())
        .args([
            "check-scp",
            "--old-scp",
            scp_full.to_str().unwrap(),
            "--old-identity",
            iam_old.to_str().unwrap(),
            "--new-scp",
            &multi_layer,
            "--format",
            "json",
        ])
        .output()
        .expect("run check-scp diff");
    assert_eq!(out_scp_diff.status.code(), Some(1));
    let j_scp: Value = serde_json::from_slice(&out_scp_diff.stdout).expect("scp json");
    assert_eq!(j_scp["classification"], "narrowed");

    let out_scp_shadow = Command::new(bin())
        .args([
            "check-scp",
            "--old-scp",
            &multi_layer,
            "--old-identity",
            iam_old.to_str().unwrap(),
            "--shadowed",
            "--format",
            "json",
        ])
        .output()
        .expect("run check-scp shadowed");
    assert_eq!(out_scp_shadow.status.code(), Some(1));
    let j_scp_sh: Value = serde_json::from_slice(&out_scp_shadow.stdout).expect("scp shadow");
    assert_eq!(j_scp_sh["diagnostics"][0]["statement_id"], "identity:R");
    assert_eq!(
        j_scp_sh["diagnostics"][0]["shadowed_by"],
        serde_json::json!(["scp[0][1]:DenyS3"])
    );

    // Invalid flag combinations -> exit 2
    let out_scp_bad = Command::new(bin())
        .args([
            "check-scp",
            "--old-scp",
            scp_full.to_str().unwrap(),
            "--old-identity",
            iam_old.to_str().unwrap(),
            "--new-scp",
            scp_deny_s3.to_str().unwrap(),
            "--shadowed",
        ])
        .output()
        .expect("run check-scp bad flags");
    assert_eq!(out_scp_bad.status.code(), Some(2));

    let out_scp_empty_seg = Command::new(bin())
        .args([
            "check-scp",
            "--old-scp",
            &format!("{},", scp_full.to_str().unwrap()),
            "--old-identity",
            iam_old.to_str().unwrap(),
            "--shadowed",
        ])
        .output()
        .expect("run check-scp empty segment");
    assert_eq!(out_scp_empty_seg.status.code(), Some(2));

    // 4. check-k8s (auto RBAC, auto NetworkPolicy, mismatched kinds -> exit 2)
    let role_old = write_tmp(
        "k8s_role_old.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r","namespace":"prod"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["create"]}]}"#,
    );
    let role_new = write_tmp(
        "k8s_role_new.json",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r","namespace":"prod"},"rules":[{"apiGroups":[""],"resources":["pods","pods/exec"],"verbs":["create"]}]}"#,
    );
    let np_old = write_tmp(
        "k8s_np_old.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"np","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"],"ingress":[{"ports":[{"protocol":"TCP","port":443}]}]}}"#,
    );
    let np_eq = write_tmp(
        "k8s_np_eq.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"np","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"ingress":[{"ports":[{"protocol":"TCP","port":443}]}],"egress":[]}}"#,
    );

    let out_k8s_rbac = Command::new(bin())
        .args([
            "check-k8s",
            role_old.to_str().unwrap(),
            role_new.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s rbac");
    assert_eq!(out_k8s_rbac.status.code(), Some(1));
    let j_rbac: Value = serde_json::from_slice(&out_k8s_rbac.stdout).expect("rbac json");
    assert_eq!(j_rbac["classification"], "widened");
    assert_eq!(j_rbac["widened_witness"]["resource"], "pods/exec");

    let out_k8s_np = Command::new(bin())
        .args([
            "check-k8s",
            "--kind",
            "auto",
            np_old.to_str().unwrap(),
            np_eq.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s netpol");
    assert_eq!(out_k8s_np.status.code(), Some(0));
    let j_np: Value = serde_json::from_slice(&out_k8s_np.stdout).expect("np json");
    assert_eq!(j_np["classification"], "equivalent");

    let out_k8s_mismatch = Command::new(bin())
        .args([
            "check-k8s",
            role_old.to_str().unwrap(),
            np_old.to_str().unwrap(),
        ])
        .output()
        .expect("run check-k8s mismatch");
    assert_eq!(out_k8s_mismatch.status.code(), Some(2));

    // 5. NetworkPolicy namespaceSelector external-peer widening regressions via CLI
    let np_eg_pods = write_tmp(
        "k8s_np_eg_pods.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{}}]}]}}"#,
    );
    let np_eg_any = write_tmp(
        "k8s_np_eg_any.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Egress"],"egress":[{}]}}"#,
    );
    let out_eg_wide = Command::new(bin())
        .args([
            "check-k8s",
            np_eg_pods.to_str().unwrap(),
            np_eg_any.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s egress external widening");
    assert_eq!(out_eg_wide.status.code(), Some(1));
    let j_eg: Value = serde_json::from_slice(&out_eg_wide.stdout).expect("egress json");
    assert_eq!(j_eg["classification"], "widened");
    assert!(j_eg["widened_witness"]["context"]
        .get("k8s:peer_ns_label/kubernetes.io/metadata.name")
        .is_none());

    let np_in_pods_both = write_tmp(
        "k8s_np_in_pods_both.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"],"ingress":[{"from":[{"podSelector":{},"namespaceSelector":{}}]}]}}"#,
    );
    let np_in_any = write_tmp(
        "k8s_np_in_any.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"],"ingress":[{}]}}"#,
    );
    let out_in_wide = Command::new(bin())
        .args([
            "diff-classify",
            "--dialect",
            "k8s-netpol",
            np_in_pods_both.to_str().unwrap(),
            np_in_any.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run diff-classify ingress external widening");
    assert_eq!(out_in_wide.status.code(), Some(1));
    let j_in: Value = serde_json::from_slice(&out_in_wide.stdout).expect("ingress json");
    assert_eq!(j_in["classification"], "widened");
    assert!(j_in["widened_witness"]["context"]
        .get("k8s:peer_ns_label/kubernetes.io/metadata.name")
        .is_none());

    let np_in_pod_only = write_tmp(
        "k8s_np_in_pod_only.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"],"ingress":[{"from":[{"podSelector":{}}]}]}}"#,
    );
    let out_ctrl = Command::new(bin())
        .args([
            "check-k8s",
            np_in_pod_only.to_str().unwrap(),
            np_in_any.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s control widening");
    assert_eq!(out_ctrl.status.code(), Some(1));
    let j_ctrl: Value = serde_json::from_slice(&out_ctrl.stdout).expect("ctrl json");
    assert_eq!(j_ctrl["classification"], "widened");

    // 6. NetworkPolicy dual-stack IPv4 vs IPv6 ipBlock family isolation via CLI
    let np_v6_only = write_tmp(
        "k8s_np_v6_only.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"::/0"}}]}]}}"#,
    );
    let np_v4_only = write_tmp(
        "k8s_np_v4_only.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}}"#,
    );
    let np_dual = write_tmp(
        "k8s_np_dual.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"api","namespace":"prod"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"::/0"}},{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}}"#,
    );

    let out_add_v4 = Command::new(bin())
        .args([
            "check-k8s",
            np_v6_only.to_str().unwrap(),
            np_dual.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s v6 -> dual");
    assert_eq!(out_add_v4.status.code(), Some(1));
    let j_add_v4: Value = serde_json::from_slice(&out_add_v4.stdout).expect("add v4 json");
    assert_eq!(j_add_v4["classification"], "widened");
    let ip_add_v4: std::net::IpAddr = j_add_v4["widened_witness"]["source_ip"]
        .as_str()
        .expect("ipv4 witness")
        .parse()
        .expect("valid ip");
    assert!(ip_add_v4.is_ipv4());

    let out_rm_v4 = Command::new(bin())
        .args([
            "check-k8s",
            np_dual.to_str().unwrap(),
            np_v6_only.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s dual -> v6");
    assert_eq!(out_rm_v4.status.code(), Some(1));
    let j_rm_v4: Value = serde_json::from_slice(&out_rm_v4.stdout).expect("rm v4 json");
    assert_eq!(j_rm_v4["classification"], "narrowed");
    let ip_rm_v4: std::net::IpAddr = j_rm_v4["narrowed_witness"]["source_ip"]
        .as_str()
        .expect("ipv4 witness")
        .parse()
        .expect("valid ip");
    assert!(ip_rm_v4.is_ipv4());

    let out_add_v6 = Command::new(bin())
        .args([
            "check-k8s",
            np_v4_only.to_str().unwrap(),
            np_dual.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run check-k8s v4 -> dual");
    assert_eq!(out_add_v6.status.code(), Some(1));
    let j_add_v6: Value = serde_json::from_slice(&out_add_v6.stdout).expect("add v6 json");
    assert_eq!(j_add_v6["classification"], "widened");
    let ip_add_v6: std::net::IpAddr = j_add_v6["widened_witness"]["source_ip"]
        .as_str()
        .expect("ipv6 witness")
        .parse()
        .expect("valid ip");
    assert!(ip_add_v6.is_ipv6());
}
