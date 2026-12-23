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
