use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use policy_ir::cidr_acl::parse_cidr_policy;
use policy_ir::envoy_rbac::parse_envoy_rbac;
use policy_ir::iam::parse_iam_policy;
use policy_smt::cidr_bv::emit_cidr_constraint;
use policy_smt::glob_re::{emit_glob_re, escape_smt_string};
use policy_smt::lower::{emit_diff_smtlib2, emit_subsumes_smtlib2};

fn find_z3() -> PathBuf {
    if let Ok(p) = std::env::var("Z3_BIN") {
        return PathBuf::from(p);
    }
    let repo_local = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.toolchain/bin/z3");
    if repo_local.is_file() {
        return repo_local;
    }
    PathBuf::from("z3")
}

fn run_z3_check_sat(script: &str) -> String {
    let mut child = Command::new(find_z3())
        .args(["-smt2", "-in"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn z3");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write smt2");
    let out = child.wait_with_output().expect("wait z3");
    assert!(
        out.status.success(),
        "z3 failed (rc={:?}):\nstderr:\n{}\nstdout:\n{}\nscript:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout),
        script
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

#[test]
fn smtlib2_emission_conformance_glob_escaping_and_case_folding() {
    let escaped = escape_smt_string(r#"a"b\u{41}c"#);
    assert!(escaped.contains("\"\""));
    assert!(escaped.contains(r"\u{5c}"));

    let ci = emit_glob_re("s3:Get?bject*", false);
    let script = format!(
        "(set-logic ALL)\n\
         (declare-const a String)\n\
         (assert (= a \"S3:getObjectAcl\"))\n\
         (assert (str.in_re a {ci}))\n\
         (check-sat)\n(exit)\n"
    );
    assert_eq!(run_z3_check_sat(&script), "sat");

    let cs = emit_glob_re("a?c*", true);
    let script_unsat = format!(
        "(set-logic ALL)\n\
         (declare-const s String)\n\
         (assert (= s \"ac\"))\n\
         (assert (str.in_re s {cs}))\n\
         (check-sat)\n(exit)\n"
    );
    assert_eq!(run_z3_check_sat(&script_unsat), "unsat");
}

#[test]
fn smtlib2_emission_conformance_cidr_masks_0_to_128() {
    use policy_ir::CidrBlock;
    let c0 = CidrBlock::parse("::/0").unwrap();
    assert_eq!(emit_cidr_constraint("ip", c0), "true");

    let c24 = CidrBlock::parse("192.0.2.0/24").unwrap();
    let c120 = CidrBlock::parse("::ffff:192.0.2.0/120").unwrap();
    let e24 = emit_cidr_constraint("ip", c24);
    let e120 = emit_cidr_constraint("ip", c120);
    let equiv = format!(
        "(set-logic ALL)\n(declare-const ip (_ BitVec 128))\n\
         (assert (xor {e24} {e120}))\n(check-sat)\n(exit)\n"
    );
    assert_eq!(run_z3_check_sat(&equiv), "unsat");

    let c25a = CidrBlock::parse("192.0.2.0/25").unwrap();
    let c25b = CidrBlock::parse("192.0.2.128/25").unwrap();
    let split = format!(
        "(set-logic ALL)\n(declare-const ip (_ BitVec 128))\n\
         (assert (xor {e24} (or {} {})))\n(check-sat)\n(exit)\n",
        emit_cidr_constraint("ip", c25a),
        emit_cidr_constraint("ip", c25b)
    );
    assert_eq!(run_z3_check_sat(&split), "unsat");
}

#[test]
fn smtlib2_emission_conformance_iam_not_resource_and_if_exists() {
    let old = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowAll","Effect":"Allow","Action":"s3:get*","Resource":"arn:aws:s3:::data/*"},
            {"Sid":"DenySecret","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::data/secret/*"}
        ]}"#,
    )
    .unwrap();
    let new_equiv = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowAll","Effect":"Allow","Action":"S3:GET*","Resource":"arn:aws:s3:::data/*"},
            {"Sid":"DenySecret","Effect":"Deny","Action":"S3:*","Resource":"arn:aws:s3:::data/secret/*"}
        ]}"#,
    )
    .unwrap();
    let smt_equiv = emit_diff_smtlib2(&old, &new_equiv).expect("emit equiv");
    assert_eq!(run_z3_check_sat(&smt_equiv), "unsat");

    // NotResource subtle bug: excludes bucket/secret/* but leaks bucket/secret root!
    let new_bug = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowNotSecret","Effect":"Allow","Action":"s3:Get*","NotResource":"arn:aws:s3:::data/secret/*"}
        ]}"#,
    )
    .unwrap();
    let smt_bug = emit_diff_smtlib2(&old, &new_bug).expect("emit diff");
    assert_eq!(run_z3_check_sat(&smt_bug), "sat");

    // Per AWS IAM semantics:
    // - Negated operators (StringNotLike == StringNotLikeIfExists) evaluate TRUE on absent keys.
    // - Positive operators (StringLike vs StringLikeIfExists) differ on absent keys.
    let p_not_like = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:*","Resource":"*"},
            {"Effect":"Deny","Action":"s3:*","Resource":"*","Condition":{"StringNotLike":{"aws:RequestTag/env":"prod-*"}}}
        ]}"#,
    )
    .unwrap();
    let p_not_like_ie = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:*","Resource":"*"},
            {"Effect":"Deny","Action":"s3:*","Resource":"*","Condition":{"StringNotLikeIfExists":{"aws:RequestTag/env":"prod-*"}}}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        run_z3_check_sat(&emit_diff_smtlib2(&p_not_like, &p_not_like_ie).unwrap()),
        "unsat"
    );

    let p_like = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"StringLike":{"aws:RequestTag/env":"prod-*"}}}
        ]}"#,
    )
    .unwrap();
    let p_like_ie = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"StringLikeIfExists":{"aws:RequestTag/env":"prod-*"}}}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        run_z3_check_sat(&emit_diff_smtlib2(&p_like, &p_like_ie).unwrap()),
        "sat"
    );
    assert_eq!(
        run_z3_check_sat(&emit_subsumes_smtlib2(&p_like, &p_like_ie).unwrap()),
        "unsat"
    );
}

#[test]
fn smtlib2_emission_conformance_envoy_and_cidr_first_match() {
    let e1 = parse_envoy_rbac(
        r#"{"action":"ALLOW","policies":{"p":{"permissions":[{"url_path":{"path":{"prefix":"/v1/"}}}],"principals":[{"any":true}]}}}"#,
    )
    .unwrap();
    let e2 = parse_envoy_rbac(
        r#"{"action":"ALLOW","policies":{"p":{"permissions":[{"and_rules":{"rules":[{"url_path":{"path":{"prefix":"/v1/"}}},{"not_rule":{"url_path":{"path":{"exact":"/v1/admin"}}}}]}}],"principals":[{"any":true}]}}}"#,
    )
    .unwrap();
    assert_eq!(
        run_z3_check_sat(&emit_subsumes_smtlib2(&e2, &e1).unwrap()),
        "unsat"
    );
    assert_eq!(
        run_z3_check_sat(&emit_subsumes_smtlib2(&e1, &e2).unwrap()),
        "sat"
    );

    let c1 = parse_cidr_policy(
        r#"{"mode":"first_match","default_action":"deny","rules":[
            {"action":"allow","cidr":"192.0.2.0/24","port":443,"proto":"tcp"}
        ]}"#,
    )
    .unwrap();
    let c2 = parse_cidr_policy(
        r#"{"mode":"first_match","default_action":"deny","rules":[
            {"action":"allow","cidr":"192.0.2.0/25","port":443,"proto":"tcp"},
            {"action":"allow","cidr":"192.0.2.128/25","port":443,"proto":"tcp"}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        run_z3_check_sat(&emit_diff_smtlib2(&c1, &c2).unwrap()),
        "unsat"
    );
}
