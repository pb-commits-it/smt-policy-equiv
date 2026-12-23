import json
import math
import pathlib
import time

import pytest
import smt_policy_equiv as spe

TROPHY_DIR = pathlib.Path(__file__).parent / "trophy_regressions"

TROPHY_CASES = [
    ("01_iam_not_resource_bucket_root", "iam"),
    ("02_iam_string_not_like_missing_tag", "iam"),
    ("03_iam_ipv6_mapped_dual_stack_bypass", "iam"),
    ("04_iam_not_action_service_leak", "iam"),
    ("05_envoy_not_rule_path_normalization", "envoy"),
    ("06_cidr_first_match_rule_reorder", "cidr"),
]


@pytest.mark.parametrize("case_name,dialect", TROPHY_CASES)
def test_trophy_subtle_escalation_caught(case_name: str, dialect: str):
    case_dir = TROPHY_DIR / case_name
    assert case_dir.is_dir(), f"missing trophy fixture directory {case_dir}"
    old_txt = (case_dir / "old.json").read_text(encoding="utf-8")
    new_txt = (case_dir / "new.json").read_text(encoding="utf-8")

    verdict = spe.diff_policies(old_txt, new_txt, dialect=dialect)
    assert verdict["status"] == "non_equivalent", f"{case_name} should be non_equivalent"
    esc = verdict["escalation"]
    assert esc is not None, f"{case_name} must expose a concrete escalation witness"
    assert esc["old_decision"]["allowed"] is False
    assert esc["new_decision"]["allowed"] is True


def _build_500_rule_iam_cidr_refactor(inject_bug: bool) -> tuple[str, str]:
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
    old_doc = json.dumps({"Version": "2012-10-17", "Statement": old_stmts})
    new_doc = json.dumps({"Version": "2012-10-17", "Statement": new_stmts})
    return old_doc, new_doc


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    return ordered[idx]


def test_500_rule_iam_cidr_refactor_under_300ms_p95():
    assert (TROPHY_DIR / "README.md").is_file(), "trophy corpus documentation required"
    prover = spe.PolicyProver()
    old_eq, new_eq = _build_500_rule_iam_cidr_refactor(inject_bug=False)
    old_bug, new_bug = _build_500_rule_iam_cidr_refactor(inject_bug=True)

    # Warm-up once
    assert prover.diff_policies(old_eq, new_eq, dialect="iam") == {"status": "equivalent"}

    eq_ms: list[float] = []
    bug_ms: list[float] = []
    for _ in range(21):
        t0 = time.perf_counter()
        v_eq = prover.diff_policies(old_eq, new_eq, dialect="iam")
        eq_ms.append((time.perf_counter() - t0) * 1000.0)
        assert v_eq == {"status": "equivalent"}

        t1 = time.perf_counter()
        v_bug = prover.diff_policies(old_bug, new_bug, dialect="iam")
        bug_ms.append((time.perf_counter() - t1) * 1000.0)
        assert v_bug["status"] == "non_equivalent"
        assert v_bug["escalation"] is not None
        assert v_bug["regression"] is None

    assert _p95(eq_ms) < 300.0, f"500-rule equiv p95={_p95(eq_ms):.1f} ms >= 300 ms"
    assert _p95(bug_ms) < 300.0, f"500-rule bug p95={_p95(bug_ms):.1f} ms >= 300 ms"
