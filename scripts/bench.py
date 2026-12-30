#!/usr/bin/env python3
"""Reproducible CPU benchmark suite for smt-policy-equiv."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import pathlib
import platform
import subprocess
import time
from typing import Any

import smt_policy_equiv as spe

REGIONS: tuple[str, ...] = (
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "ap-northeast-1",
)


def resolve_z3_bin() -> str:
    env_z3 = os.environ.get("Z3_BIN", "").strip()
    if env_z3:
        return env_z3
    local_z3 = pathlib.Path(".toolchain/bin/z3")
    if local_z3.is_file():
        return str(local_z3)
    return "z3"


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
    """500 flat per-bucket statements refactored into 5 consolidated regional statements."""
    old_stmts: list[dict[str, Any]] = []
    new_stmts: list[dict[str, Any]] = []
    for r, region in enumerate(REGIONS):
        region_resources: list[str] = []
        for b in range(100):
            idx = r * 100 + b
            res_ok = f"arn:aws:s3:::data-lake-{region}-b{b:03d}/*"
            old_stmts.append({
                "Sid": f"Bucket{idx:03d}",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": res_ok,
                "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
            })
        for b in range(99, -1, -1):
            if inject_bug and r == len(REGIONS) - 1 and b == 99:
                region_resources.append(f"arn:aws:s3:::data-lake-{region}-b{b:03d}*")
            else:
                region_resources.append(f"arn:aws:s3:::data-lake-{region}-b{b:03d}/*")
        new_stmts.append({
            "Sid": f"RegionConsolidated{r:02d}",
            "Effect": "Allow",
            "Action": ["S3:getObject"],
            "Resource": region_resources,
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        })
    return (
        json.dumps({"Version": "2012-10-17", "Statement": old_stmts}),
        json.dumps({"Version": "2012-10-17", "Statement": new_stmts}),
    )


def build_iam_cidr_split(n_pairs: int, inject_bug: bool) -> tuple[str, str]:
    old_stmts: list[dict[str, Any]] = []
    new_stmts: list[dict[str, Any]] = []
    for i in range(n_pairs):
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
        res_b = f"arn:aws:s3:::tenant-{i:03d}*" if (inject_bug and i == n_pairs - 1) else res_ok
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


def build_iam_cidr_split_500(inject_bug: bool) -> tuple[str, str]:
    return build_iam_cidr_split(250, inject_bug)


def build_cidr_acl_500(inject_bug: bool) -> tuple[str, str]:
    old_rules: list[dict[str, Any]] = []
    new_rules: list[dict[str, Any]] = []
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


def build_scp_effective_500(inject_bug: bool) -> tuple[str, str, str]:
    """500-statement AWS SCP effective intersection (/24 -> 2x/25 deny split) with identity policy."""
    old_stmts: list[dict[str, Any]] = [
        {"Sid": "FullAWSAccess", "Effect": "Allow", "Action": "*", "Resource": "*"}
    ]
    new_stmts: list[dict[str, Any]] = [
        {"Sid": "FullAWSAccess", "Effect": "Allow", "Action": "*", "Resource": "*"}
    ]
    for i in range(250):
        octet = i & 0xFF
        res_ok = f"arn:aws:s3:::tenant-{i:03d}/secret/*"
        old_stmts.append({
            "Sid": f"DenyOld{i:03d}",
            "Effect": "Deny",
            "Action": "s3:GetObject",
            "Resource": res_ok,
            "Condition": {"IpAddress": {"aws:SourceIp": f"169.254.{octet}.0/24"}},
        })
        new_stmts.append({
            "Sid": f"DenyNew{i:03d}A",
            "Effect": "Deny",
            "Action": "s3:GetObject",
            "Resource": res_ok,
            "Condition": {"IpAddress": {"aws:SourceIp": f"169.254.{octet}.0/25"}},
        })
        res_b = f"arn:aws:s3:::tenant-{i:03d}/secret/sub/*" if (inject_bug and i == 249) else res_ok
        new_stmts.append({
            "Sid": f"DenyNew{i:03d}B",
            "Effect": "Deny",
            "Action": "s3:GetObject",
            "Resource": res_b,
            "Condition": {"IpAddress": {"aws:SourceIp": f"169.254.{octet}.128/25"}},
        })
    identity = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AppTenantRead",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
            }
        ],
    })
    return (
        json.dumps({"Version": "2012-10-17", "Statement": old_stmts}),
        json.dumps({"Version": "2012-10-17", "Statement": new_stmts}),
        identity,
    )


def build_k8s_netpol_500(inject_bug: bool) -> tuple[str, str]:
    """500-rule Kubernetes NetworkPolicy ingress CIDR /24 -> 2x/25 split refactor."""
    old_ingress: list[dict[str, Any]] = []
    new_ingress: list[dict[str, Any]] = []
    for i in range(250):
        octet = i & 0xFF
        old_ingress.append({
            "from": [{"ipBlock": {"cidr": f"169.254.{octet}.0/24"}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        })
        new_ingress.append({
            "from": [{"ipBlock": {"cidr": f"169.254.{octet}.0/25"}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        })
        port_b: dict[str, Any] = (
            {"protocol": "TCP", "port": 443, "endPort": 8443}
            if (inject_bug and i == 249)
            else {"protocol": "TCP", "port": 443}
        )
        new_ingress.append({
            "from": [{"ipBlock": {"cidr": f"169.254.{octet}.128/25"}}],
            "ports": [port_b],
        })
    base_meta = {"name": "gw-ingress-500", "namespace": "prod"}
    pod_sel = {"matchLabels": {"app": "ingress-gw"}}
    return (
        json.dumps({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": base_meta,
            "spec": {"podSelector": pod_sel, "policyTypes": ["Ingress"], "ingress": old_ingress},
        }),
        json.dumps({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": base_meta,
            "spec": {"podSelector": pod_sel, "policyTypes": ["Ingress"], "ingress": new_ingress},
        }),
    )


def build_shadowed_100() -> str:
    """100-rule first-match CIDR policy containing 10 shadowed host rules and 10 redundant denies."""
    rules: list[dict[str, Any]] = []
    for i in range(80):
        rules.append({
            "id": f"allow_net_{i:02d}",
            "action": "allow",
            "cidr": f"169.254.{i}.0/24",
            "port": 443,
            "proto": "tcp",
        })
    for i in range(10):
        rules.append({
            "id": f"shadowed_host_{i:02d}",
            "action": "deny",
            "cidr": f"169.254.{i}.5/32",
            "port": 443,
            "proto": "tcp",
        })
    for i in range(10):
        rules.append({
            "id": f"redundant_default_deny_{i:02d}",
            "action": "deny",
            "cidr": f"169.254.{200 + i}.0/24",
            "port": 80,
            "proto": "tcp",
        })
    return json.dumps({"mode": "first_match", "default_action": "deny", "rules": rules})


def _smt_quote(s: str) -> str:
    return '"' + s.replace('"', '""') + '"'


def _naive_glob_to_re(pattern: str, *, case_sensitive: bool) -> str:
    parts: list[str] = []
    lit_buf: list[str] = []

    def flush_lit() -> None:
        if not lit_buf:
            return
        chunk = "".join(lit_buf)
        lit_buf.clear()
        if case_sensitive:
            parts.append(f"(str.to_re {_smt_quote(chunk)})")
        else:
            for ch in chunk:
                lo, hi = ch.lower(), ch.upper()
                if lo != hi:
                    parts.append(f"(re.union (str.to_re {_smt_quote(lo)}) (str.to_re {_smt_quote(hi)}))")
                else:
                    parts.append(f"(str.to_re {_smt_quote(ch)})")

    for ch in pattern:
        if ch == "*":
            flush_lit()
            parts.append("(re.* re.allchar)")
        elif ch == "?":
            flush_lit()
            parts.append("re.allchar")
        else:
            lit_buf.append(ch)
    flush_lit()
    if not parts:
        return '(str.to_re "")'
    if len(parts) == 1:
        return parts[0]
    return f"(re.++ {' '.join(parts)})"


def _naive_cidr_to_bv128(cidr_raw: str) -> str:
    net = ipaddress.ip_network(cidr_raw, strict=False)
    if isinstance(net, ipaddress.IPv4Network):
        prefix_len = 96 + net.prefixlen
        net_int = (0xFFFF << 32) | int(net.network_address)
    else:
        prefix_len = net.prefixlen
        net_int = int(net.network_address)
    mask_int = 0 if prefix_len == 0 else (((1 << 128) - 1) ^ ((1 << (128 - prefix_len)) - 1))
    masked_net = net_int & mask_int
    return f"(and source_ip_present (= (bvand source_ip #x{mask_int:032x}) #x{masked_net:032x}))"


def _naive_stmt_expr(stmt: dict[str, Any]) -> str:
    clauses: list[str] = []
    actions = stmt["Action"]
    if isinstance(actions, str):
        actions = [actions]
    act_terms = [
        f"(str.in_re action {_naive_glob_to_re(a, case_sensitive=False)})"
        for a in actions
    ]
    clauses.append(act_terms[0] if len(act_terms) == 1 else f"(or {' '.join(act_terms)})")

    resources = stmt["Resource"]
    if isinstance(resources, str):
        resources = [resources]
    res_terms = [
        f"(str.in_re resource {_naive_glob_to_re(r, case_sensitive=True)})"
        for r in resources
    ]
    clauses.append(res_terms[0] if len(res_terms) == 1 else f"(or {' '.join(res_terms)})")

    cond = stmt.get("Condition", {})
    ip_block = cond.get("IpAddress", {})
    if "aws:SourceIp" in ip_block:
        cidrs = ip_block["aws:SourceIp"]
        if isinstance(cidrs, str):
            cidrs = [cidrs]
        cidr_terms = [_naive_cidr_to_bv128(c) for c in cidrs]
        clauses.append(cidr_terms[0] if len(cidr_terms) == 1 else f"(or {' '.join(cidr_terms)})")
    return f"(and {' '.join(clauses)})"


def _naive_policy_expr(doc: dict[str, Any]) -> str:
    allows = [_naive_stmt_expr(s) for s in doc["Statement"] if s["Effect"] == "Allow"]
    denies = [_naive_stmt_expr(s) for s in doc["Statement"] if s["Effect"] == "Deny"]
    allow_e = "false" if not allows else (allows[0] if len(allows) == 1 else f"(or {' '.join(allows)})")
    if not denies:
        return allow_e
    deny_e = denies[0] if len(denies) == 1 else f"(or {' '.join(denies)})"
    return f"(and {allow_e} (not {deny_e}))"


def emit_naive_iam_cidr_smtlib2(old_json: str, new_json: str) -> str:
    """Monolithic unfactored str.in_re + bvand SMT-LIB 2.6 baseline (no trie, no CSE, no CEGAR)."""
    old_doc = json.loads(old_json)
    new_doc = json.loads(new_json)
    lines = [
        "(set-logic ALL)",
        "(declare-const action String)",
        "(declare-const resource String)",
        "(declare-const source_ip_present Bool)",
        "(declare-const source_ip (_ BitVec 128))",
        f"(define-fun auth_old () Bool {_naive_policy_expr(old_doc)})",
        f"(define-fun auth_new () Bool {_naive_policy_expr(new_doc)})",
        "(assert (xor auth_old auth_new))",
        "(check-sat)",
        "(exit)",
    ]
    return "\n".join(lines) + "\n"


def run_naive_baseline(
    z3_bin: str,
    n_pairs: int,
    timeout_s: float = 30.0,
    *,
    inject_bug: bool = False,
) -> dict[str, Any]:
    old_s, new_s = build_iam_cidr_split(n_pairs, inject_bug=inject_bug)
    smt = emit_naive_iam_cidr_smtlib2(old_s, new_s)
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [z3_bin, "-smt2", "-in"],
            input=smt,
            text=True,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        verdict = lines[0] if lines else f"error(rc={proc.returncode})"
        return {
            "rules": n_pairs * 2,
            "status": verdict,
            "elapsed_ms": round(dt_ms, 2),
            "timeout_ms": int(timeout_s * 1000),
        }
    except subprocess.TimeoutExpired:
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "rules": n_pairs * 2,
            "status": "timeout",
            "elapsed_ms": round(dt_ms, 2),
            "timeout_ms": int(timeout_s * 1000),
        }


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


def bench_scp_classify(prover: spe.PolicyProver, old_scp: str, new_scp: str, identity: str, n: int = 21) -> dict[str, Any]:
    v = prover.check_scp([old_scp], identity, [new_scp])
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        v = prover.check_scp([old_scp], identity, [new_scp])
        samples.append((time.perf_counter() - t0) * 1000.0)
    stats = summarize(samples)
    stats["classification"] = v["classification"]
    return stats


def bench_k8s_classify(prover: spe.PolicyProver, old_m: str, new_m: str, n: int = 21) -> dict[str, Any]:
    v = prover.check_k8s(old_m, new_m, kind="netpol")
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        v = prover.check_k8s(old_m, new_m, kind="netpol")
        samples.append((time.perf_counter() - t0) * 1000.0)
    stats = summarize(samples)
    stats["classification"] = v["classification"]
    return stats


def bench_shadowed(prover: spe.PolicyProver, policy_s: str, dialect: str, n: int = 21) -> dict[str, Any]:
    v = prover.detect_shadowed_rules(policy_s, dialect=dialect)
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        v = prover.detect_shadowed_rules(policy_s, dialect=dialect)
        samples.append((time.perf_counter() - t0) * 1000.0)
    stats = summarize(samples)
    stats["dead_count"] = v["dead_count"]
    return stats


def _git_head_sha() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reproducible CPU benchmark suite for smt-policy-equiv.")
    parser.add_argument(
        "--include-baseline",
        action="store_true",
        help="Also run the unfactored monolithic str.in_re + bvand Z3 baseline (50 and 500 statements).",
    )
    parser.add_argument(
        "--baseline-timeout-s",
        type=float,
        default=30.0,
        help="Per-query timeout in seconds for --include-baseline (default: 30.0).",
    )
    args = parser.parse_args(argv)

    z3_bin = resolve_z3_bin()
    prover = spe.PolicyProver()
    z3_ver = subprocess.check_output([z3_bin, "--version"], text=True).strip()

    results: dict[str, Any] = {
        "commit_sha": _git_head_sha(),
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
            "scp_500_effective_equiv": bench_scp_classify(prover, *build_scp_effective_500(False)),
            "scp_500_effective_bug": bench_scp_classify(prover, *build_scp_effective_500(True)),
            "k8s_netpol_500_cidr_equiv": bench_k8s_classify(prover, *build_k8s_netpol_500(False)),
            "k8s_netpol_500_cidr_bug": bench_k8s_classify(prover, *build_k8s_netpol_500(True)),
            "shadowed_100_rules_audit": bench_shadowed(prover, build_shadowed_100(), "cidr"),
        },
        "trophies": {},
    }

    if args.include_baseline:
        results["naive_baseline"] = {
            "iam_cidr_50_equiv": run_naive_baseline(z3_bin, 25, args.baseline_timeout_s, inject_bug=False),
            "iam_cidr_500_equiv": run_naive_baseline(z3_bin, 250, args.baseline_timeout_s, inject_bug=False),
        }

    trophy_root = pathlib.Path("tests/trophy_regressions")
    for case_dir in sorted(p for p in trophy_root.iterdir() if p.is_dir()):
        old_txt = (case_dir / "old.json").read_text(encoding="utf-8")
        new_txt = (case_dir / "new.json").read_text(encoding="utf-8")
        if "_scp_" in case_dir.name:
            dialect = "scp"
            id_txt = (case_dir / "identity.json").read_text(encoding="utf-8")
            t0 = time.perf_counter()
            v = prover.check_scp([old_txt], id_txt, [new_txt])
            dt = (time.perf_counter() - t0) * 1000.0
            results["trophies"][case_dir.name] = {
                "dialect": dialect,
                "ms": round(dt, 2),
                "classification": v["classification"],
                "widened_witness": v.get("widened_witness"),
                "narrowed_witness": v.get("narrowed_witness"),
            }
        elif "_k8s_" in case_dir.name:
            dialect = "k8s-rbac" if "rbac" in case_dir.name else "k8s-netpol"
            t0 = time.perf_counter()
            v = prover.check_k8s(old_txt, new_txt, kind="auto")
            dt = (time.perf_counter() - t0) * 1000.0
            results["trophies"][case_dir.name] = {
                "dialect": dialect,
                "ms": round(dt, 2),
                "classification": v["classification"],
                "widened_witness": v.get("widened_witness"),
                "narrowed_witness": v.get("narrowed_witness"),
            }
        else:
            dialect = "envoy" if "envoy" in case_dir.name else ("cidr" if "cidr" in case_dir.name else "iam")
            t0 = time.perf_counter()
            v = prover.diff_classify(old_txt, new_txt, dialect=dialect)
            dt = (time.perf_counter() - t0) * 1000.0
            results["trophies"][case_dir.name] = {
                "dialect": dialect,
                "ms": round(dt, 2),
                "classification": v["classification"],
                "widened_witness": v.get("widened_witness"),
                "narrowed_witness": v.get("narrowed_witness"),
            }

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
