import base64
import json
import math
import pathlib
import re
import time
import xml.etree.ElementTree as ET

import pytest
import smt_policy_equiv as spe

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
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


def test_svg_plates_use_crate_version_not_commit_sha_and_match_readme():
    cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml)
    assert m_ver is not None, "workspace version missing from Cargo.toml"
    crate_ver = m_ver.group(1)

    readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    # README L107-110 (1-indexed) hold the 4 measured 500-rule rows.
    bench_rows = [
        line for line in readme_lines
        if line.startswith("| IAM ") and "ms`" in line
    ]
    assert len(bench_rows) == 4, f"expected 4 README benchmark rows, got {len(bench_rows)}"
    expected_numbers: list[tuple[str, str]] = []
    for row in bench_rows:
        ms_vals = re.findall(r"`(\d+\.\d+)\s+ms`", row)
        assert len(ms_vals) == 4, f"expected min/p50/p95/max in row: {row}"
        # p50 is index 1, p95 is index 2
        expected_numbers.append((ms_vals[1], ms_vals[2]))

    sha_re = re.compile(r"\bcommit\s+[0-9a-f]{7,40}\b", re.IGNORECASE)
    for svg_name in ("assets/smt-pipeline.svg", "assets/smt-pipeline-dark.svg"):
        svg_text = (REPO_ROOT / svg_name).read_text(encoding="utf-8")
        assert sha_re.search(svg_text) is None, f"stale commit SHA found in {svg_name}"
        assert f"v{crate_ver}" in svg_text, f"crate version v{crate_ver} missing from {svg_name}"
        for p50, p95 in expected_numbers:
            assert p50 in svg_text and p95 in svg_text, (
                f"{svg_name} missing README numbers p50={p50}, p95={p95}"
            )


def _number_token_in_readme(readme_plain: str, token: str) -> bool:
    if "/" in token:
        left, right = (part.strip() for part in token.split("/", 1))
        pattern = (
            r"(?<![0-9])(?<!\d\.)(?<!\d,)"
            + re.escape(left)
            + r"\s*/\s*"
            + re.escape(right)
            + r"(?![0-9%])(?!\.\d)(?!,\d)"
        )
    elif token.endswith("%"):
        pattern = r"(?<![0-9])(?<!\d\.)(?<!\d,)" + re.escape(token) + r"(?![0-9%])"
    else:
        pattern = (
            r"(?<![0-9])(?<!\d\.)(?<!\d,)"
            + re.escape(token)
            + r"(?![0-9%])(?!\.\d)(?!,\d)"
        )
    return re.search(pattern, readme_plain) is not None


def _parse_axis_tick_ms(label: str) -> float:
    cleaned = label.strip()
    if cleaned.endswith(" ms"):
        cleaned = cleaned[:-3].strip()
    cleaned = cleaned.replace(",", "")
    assert re.fullmatch(r"\d+(?:\.\d+)?", cleaned), f"invalid axis tick: {label!r}"
    return float(cleaned)


def test_architecture_plates_numbers_and_figures_match_readme():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_plain = re.sub(r"[`*]", "", readme)

    plate_num_re = re.compile(
        r"\d+(?:,\d{3})*\s*/\s*\d+(?:,\d{3})*|\d+\.\d+\.\d+|\d+(?:,\d{3})*(?:\.\d+)?%?"
    )
    svg_ns = "{http://www.w3.org/2000/svg}"
    plate_lines_by_file: dict[str, list[str]] = {}
    missing: list[tuple[str, str, str]] = []

    for rel_svg in ("assets/smt-pipeline.svg", "assets/smt-pipeline-dark.svg"):
        raw_bytes = (REPO_ROOT / rel_svg).read_bytes()
        assert len(raw_bytes) < 250_000, (
            f"{rel_svg}: {len(raw_bytes)} bytes exceeds 250 KB limit"
        )
        svg_text = raw_bytes.decode("utf-8")
        svg_root = ET.fromstring(svg_text)

        visible_lines: list[str] = []
        non_tick_lines: list[str] = []
        axis_ticks: list[str] = []
        for elem in svg_root.iter(f"{svg_ns}text"):
            line = "".join(elem.itertext()).strip()
            if not line:
                continue
            visible_lines.append(line)
            if elem.get("data-axis-tick") == "true":
                axis_ticks.append(line)
            else:
                non_tick_lines.append(line)

        assert visible_lines, rel_svg
        plate_lines_by_file[rel_svg] = visible_lines

        all_checked_nodes = [
            *non_tick_lines,
            *[
                "".join(elem.itertext()).strip()
                for tag in ("title", "desc")
                for elem in svg_root.iter(f"{svg_ns}{tag}")
                if "".join(elem.itertext()).strip()
            ],
        ]
        for line in all_checked_nodes:
            for tok in plate_num_re.findall(line):
                if not _number_token_in_readme(readme_plain, tok):
                    missing.append((rel_svg, tok, line))

        if axis_ticks:
            assert 2 <= len(axis_ticks) <= 10, f"{rel_svg}: unexpected axis tick count"
            vals = [_parse_axis_tick_ms(t) for t in axis_ticks]
            assert vals[0] == 0.0, f"{rel_svg}: axis ticks must start at 0, got {axis_ticks}"
            step = vals[1] - vals[0]
            assert step > 0.0, f"{rel_svg}: non-positive axis tick step {axis_ticks}"
            for a, b in zip(vals, vals[1:]):
                assert abs((b - a) - step) <= step * 1e-6, (
                    f"{rel_svg}: non-uniform axis ticks {axis_ticks}"
                )

    assert not missing, f"Plate numbers missing from README.md: {missing}"
    assert (
        plate_lines_by_file["assets/smt-pipeline.svg"]
        == plate_lines_by_file["assets/smt-pipeline-dark.svg"]
    )
    assert not _number_token_in_readme(readme_plain, "987654")


def test_architecture_plates_embed_woff2_fonts_under_250kb():
    for rel_svg in ("assets/smt-pipeline.svg", "assets/smt-pipeline-dark.svg"):
        raw_bytes = (REPO_ROOT / rel_svg).read_bytes()
        assert len(raw_bytes) < 250_000, (
            f"{rel_svg}: {len(raw_bytes)} bytes exceeds 250 KB limit"
        )
        svg_text = raw_bytes.decode("utf-8")
        b64_blobs = re.findall(r"data:font/woff2;base64,([A-Za-z0-9+/=]+)", svg_text)
        assert len(b64_blobs) >= 2, f"{rel_svg}: missing embedded WOFF2 @font-face rules"
        for idx, b64 in enumerate(b64_blobs):
            decoded = base64.b64decode(b64)
            assert decoded[:4] == b"wOF2", f"{rel_svg}: font blob #{idx} missing wOF2 signature"


