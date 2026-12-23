use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use policy_ir::iam::parse_iam_policy;
use policy_smt::lower::emit_diff_smtlib2;
use policy_smt::trie_re::PrefixTrie;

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

fn z3_sat(script: &str) -> String {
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
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "z3 stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

#[test]
fn prefix_trie_coalesces_exact_and_wildcard_soundly() {
    let mut trie = PrefixTrie::default();
    trie.insert("arn:aws:s3:::app", false);
    trie.insert("arn:aws:s3:::app/logs/", true);
    trie.insert("arn:aws:s3:::app/logs/2026", false); // subsumed by app/logs/*
    let re = trie.emit_re();
    let script = format!(
        "(set-logic ALL)\n\
         (declare-const s String)\n\
         (define-fun trie_m () Bool (str.in_re s {re}))\n\
         (define-fun raw_m () Bool (or (= s \"arn:aws:s3:::app\") \
           (str.in_re s (re.++ (str.to_re \"arn:aws:s3:::app/logs/\") (re.* re.allchar)))))\n\
         (assert (xor trie_m raw_m))\n\
         (check-sat)\n(exit)\n"
    );
    assert_eq!(z3_sat(&script), "unsat");
}

#[test]
fn negative_numeric_and_backslash_quotes_in_iam_lower_cleanly() {
    let p1 = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow",
            "Action":"s3:GetObject",
            "Resource":"arn:aws:s3:::bucket/a\"b\\u{41}c",
            "Condition":{"NumericGreaterThanEquals":{"custom:offset":-42}}
        }]}"#,
    )
    .unwrap();
    let p2 = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow",
            "Action":"s3:GetObject",
            "Resource":"arn:aws:s3:::bucket/a\"b\\u{41}c",
            "Condition":{"NumericGreaterThan":{"custom:offset":-43}}
        }]}"#,
    )
    .unwrap();
    assert_eq!(z3_sat(&emit_diff_smtlib2(&p1, &p2).unwrap()), "unsat");
}
