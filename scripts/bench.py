#!/usr/bin/env python3
"""Reproducible CPU benchmark suite for smt-policy-equiv."""
from __future__ import annotations

import json
import math
import pathlib
import platform
import subprocess
import sys
import time
from typing import Any

import smt_policy_equiv as spe


def summarize(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    p50 = ordered[(n - 1) // 2]
    p95 = ordered[min(n - 1, int(0.95 * (n - 1)))]
    return {
        "n": n,
        "min_ms": round(ordered[0], 2),
        "p50_ms": round(p50, 2),
        "p95_ms": round(p95, 2),
        "max_ms": round(ordered[-1], 2),
    }


def build_iam_trie_500(inject_bug: bool) -> tuple[str, str]:
    old_stmts = []
    new_stmts = []
    for i in range(500):
        res_ok = f"arn:aws:s3:::data-lake-{i:03d}/*"
        old_stmts.append({
            "Sid": f"Bucket{i:03d}",
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": res_ok,
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        })
        res_new = f"arn:aws:s3:::data-lake-{i:03d}*" if (inject_bug and i == 499) else res_ok
        new_stmts.append({
            "Sid": f"Bucket{i:03d}",
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": res_new,
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        })
    return (
        json.dumps({"Version": "2012-10-17", "Statement": old_stmts}),
        json.dumps({"Version": "2012-10-17", "Statement": new_stmts}),
    )


def build_iam_cidr_split_500(inject_bug: bool) -> tuple[str, str]:
    old_stmts = []
    new_stmts = []
    for i in range(250):
        octet = i & 0xFF
        res_ok = f"arn:aws:s3:::tenant-{i:03d}/*"
        old_stmts.append({
            "Sid": f"TenantOld{i:03d}",
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": res_ok,
            "Condition": {"IpAddress": {"aws:SourceIp": f"169.254.{octet}.0/24"}},
        })
        new_stmts.append({
            "Sid": f"TenantNew{i:03d}A",
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": res_ok,
            "Condition": {"IpAddress": {"aws:SourceIp": f"169.254.{octet}.0/25"}},
        })
        res_b = f"arn:aws:s3:::tenant-{i:03d}*" if (inject_bug and i == 249) else res_ok
        new_stmts.append({
            "Sid": f"TenantNew{i:03d}B",
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": res_b,
            "Condition": {"IpAddress": {"aws:SourceIp": f"169.254.{octet}.128/25"}},
        })
    return (
        json.dumps({"Version": "2012-10-17", "Statement": old_stmts}),
        json.dumps({"Version": "2012-10-17", "Statement": new_stmts}),
    )


def build_cidr_acl_500(inject_bug: bool) -> tuple[str, str]:
    old_rules = []
    new_rules = []
    for i in range(250):
        octet = i & 0xFF
        old_rules.append({
            "id": f"old_{i:03d}",
            "action": "allow",
            "cidr": f"169.254.{octet}.0/24",
            "port": 443,
            "proto": "tcp",
        })
        new_rules.append({
            "id": f"new_{i:03d}_a",
            "action": "allow",
            "cidr": f"169.254.{octet}.0/25",
            "port": 443,
            "proto": "tcp",
        })
        port_b = [443, 8443] if (inject_bug and i == 249) else None
        rule_b: dict[str, Any] = {
            "id": f"new_{i:03d}_b",
            "action": "allow",
            "cidr": f"169.254.{octet}.128/25",
            "proto": "tcp",
        }
        if port_b is not None:
            rule_b["port_range"] = port_b
        else:
            rule_b["port"] = 443
        new_rules.append(rule_b)
    return (
        json.dumps({"mode": "first_match", "default_action": "deny", "rules": old_rules}),
        json.dumps({"mode": "first_match", "default_action": "deny", "rules": new_rules}),
    )


def bench_case(prover: spe.PolicyProver, dialect: str, old_s: str, new_s: str, n: int = 21) -> dict[str, Any]:
    # Warm-up
    v = prover.diff_policies(old_s, new_s, dialect=dialect)
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        v = prover.diff_policies(old_s, new_s, dialect=dialect)
        samples.append((time.perf_counter() - t0) * 1000.0)
    stats = summarize(samples)
    stats["status"] = v["status"]
    return stats


def main() -> int:
    prover = spe.PolicyProver()
    z3_ver = subprocess.check_output(
        [str(pathlib.Path(".toolchain/bin/z3")) if pathlib.Path(".toolchain/bin/z3").is_file() else "z3", "--version"],
        text=True,
    ).strip()
    git_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()

    results: dict[str, Any] = {
        "commit_sha": git_sha,
        "z3_version": z3_ver,
        "python_version": platform.python_version(),
        "machine": platform.machine(),
        "gpu_used": "not measured (CPU-only)",
        "benchmarks": {
            "iam_500_trie_equiv": bench_case(prover, "iam", *build_iam_trie_500(False)),
            "iam_500_trie_bug": bench_case(prover, "iam", *build_iam_trie_500(True)),
            "iam_cidr_500_split_equiv": bench_case(prover, "iam", *build_iam_cidr_split_500(False)),
            "iam_cidr_500_split_bug": bench_case(prover, "iam", *build_iam_cidr_split_500(True)),
            "cidr_500_first_match_equiv": bench_case(prover, "cidr", *build_cidr_acl_500(False)),
            "cidr_500_first_match_bug": bench_case(prover, "cidr", *build_cidr_acl_500(True)),
        },
        "trophies": {},
    }

    trophy_root = pathlib.Path("tests/trophy_regressions")
    for case_dir in sorted(p for p in trophy_root.iterdir() if p.is_dir()):
        dialect = "envoy" if "envoy" in case_dir.name else ("cidr" if "cidr" in case_dir.name else "iam")
        old_txt = (case_dir / "old.json").read_text(encoding="utf-8")
        new_txt = (case_dir / "new.json").read_text(encoding="utf-8")
        t0 = time.perf_counter()
        v = prover.diff_policies(old_txt, new_txt, dialect=dialect)
        dt = (time.perf_counter() - t0) * 1000.0
        results["trophies"][case_dir.name] = {
            "dialect": dialect,
            "ms": round(dt, 2),
            "status": v["status"],
            "escalation": v.get("escalation"),
        }

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
