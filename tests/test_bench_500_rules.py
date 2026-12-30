import ast
import base64
import importlib.util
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


def _load_bench_module():
    spec = importlib.util.spec_from_file_location("smt_policy_equiv_bench", REPO_ROOT / "scripts/bench.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _bench_py_benchmark_keys() -> list[str]:
    tree = ast.parse((REPO_ROOT / "scripts/bench.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == "benchmarks" and isinstance(v, ast.Dict):
                    return [
                        bk.value
                        for bk in v.keys
                        if isinstance(bk, ast.Constant) and isinstance(bk.value, str)
                    ]
    raise AssertionError("could not locate 'benchmarks' dict literal in scripts/bench.py")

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


def test_v02_trophies_07_08_09_detected_with_minimal_witnesses():
    # Trophy 07: SCP missing FullAWSAccess implicitly denies all identity access -> narrowed
    d07 = TROPHY_DIR / "07_scp_implicit_deny_missing_allow"
    rep07 = spe.check_scp(
        [(d07 / "old.json").read_text(encoding="utf-8")],
        (d07 / "identity.json").read_text(encoding="utf-8"),
        [(d07 / "new.json").read_text(encoding="utf-8")],
    )
    assert rep07["classification"] == "narrowed"
    nw07 = rep07["narrowed_witness"]
    assert nw07 is not None
    assert nw07["old_decision"]["allowed"] is True
    assert nw07["new_decision"]["allowed"] is False

    # Trophy 08: K8s RBAC subresource exec leak -> widened with */exec witness shape
    d08 = TROPHY_DIR / "08_k8s_rbac_subresource_exec_leak"
    rep08 = spe.check_k8s(
        (d08 / "old.json").read_text(encoding="utf-8"),
        (d08 / "new.json").read_text(encoding="utf-8"),
        kind="auto",
    )
    assert rep08["classification"] == "widened"
    ww08 = rep08["widened_witness"]
    assert ww08 is not None
    assert ww08["old_decision"]["allowed"] is False
    assert ww08["new_decision"]["allowed"] is True
    assert ww08["resource"].endswith("/exec") and len(ww08["resource"]) > len("/exec")

    # Trophy 09: K8s NetworkPolicy AND -> OR peer split bypass -> widened
    d09 = TROPHY_DIR / "09_k8s_netpol_peer_and_vs_or_bypass"
    rep09 = spe.check_k8s(
        (d09 / "old.json").read_text(encoding="utf-8"),
        (d09 / "new.json").read_text(encoding="utf-8"),
        kind="auto",
    )
    assert rep09["classification"] == "widened"
    ww09 = rep09["widened_witness"]
    assert ww09 is not None
    assert ww09["old_decision"]["allowed"] is False
    assert ww09["new_decision"]["allowed"] is True
    assert ww09["dst_port"] == 5432 and ww09["proto"] == 6
    assert "k8s:peer_ns_label/kubernetes.io/metadata.name" in ww09["context"]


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


def test_iam_500_trie_refactor_is_structurally_distinct_and_proves_equivalence():
    bench = _load_bench_module()
    old_s, new_s = bench.build_iam_trie_500(False)
    assert old_s != new_s, "build_iam_trie_500(False) must not compare byte-identical JSON"

    old_doc = json.loads(old_s)
    new_doc = json.loads(new_s)
    assert old_doc != new_doc
    assert len(old_doc["Statement"]) == 500
    assert len(new_doc["Statement"]) != len(old_doc["Statement"])

    smt2 = spe.emit_smtlib2(old_s, new_s, dialect="iam")
    m_old = re.search(r"(?m)^\(define-fun auth_old \(\) Bool (.+)\)$", smt2)
    m_new = re.search(r"(?m)^\(define-fun auth_new \(\) Bool (.+)\)$", smt2)
    assert m_old is not None and m_new is not None, "emit_smtlib2 missing auth_old/auth_new definitions"
    assert m_old.group(1) != m_new.group(1), "lowered SMT auth_old and auth_new must be structurally distinct"

    prover = spe.PolicyProver()
    assert prover.diff_policies(old_s, new_s, dialect="iam") == {"status": "equivalent"}

    old_b, new_b = bench.build_iam_trie_500(True)
    v_bug = prover.diff_policies(old_b, new_b, dialect="iam")
    assert v_bug["status"] == "non_equivalent"
    assert v_bug["escalation"] is not None
    assert v_bug["regression"] is None
    esc_res = v_bug["escalation"]["resource"]
    assert esc_res.startswith("arn:aws:s3:::data-lake-ap-northeast-1-b099")
    assert not esc_res.startswith("arn:aws:s3:::data-lake-ap-northeast-1-b099/")

    eq_ms: list[float] = []
    bug_ms: list[float] = []
    for _ in range(21):
        t0 = time.perf_counter()
        assert prover.diff_policies(old_s, new_s, dialect="iam") == {"status": "equivalent"}
        eq_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        vb = prover.diff_policies(old_b, new_b, dialect="iam")
        bug_ms.append((time.perf_counter() - t1) * 1000.0)
        assert vb["status"] == "non_equivalent"
        assert vb["escalation"] is not None
        assert vb["regression"] is None

    assert _p95(eq_ms) < 300.0, f"500-rule IAM trie equiv p95={_p95(eq_ms):.1f} ms >= 300 ms"
    assert _p95(bug_ms) < 300.0, f"500-rule IAM trie bug p95={_p95(bug_ms):.1f} ms >= 300 ms"


def test_naive_baseline_emitter_exists_and_is_semantically_faithful():
    bench = _load_bench_module()
    z3_bin = bench.resolve_z3_bin()

    old_eq, new_eq = bench.build_iam_cidr_split(2, inject_bug=False)
    smt_eq = bench.emit_naive_iam_cidr_smtlib2(old_eq, new_eq)
    assert "(str.in_re resource" in smt_eq
    assert "bvand" in smt_eq

    res_eq = bench.run_naive_baseline(z3_bin, n_pairs=2, timeout_s=10.0, inject_bug=False)
    assert res_eq["rules"] == 4
    assert res_eq["status"] == "unsat", f"expected unsat on equivalent n_pairs=2 baseline, got {res_eq}"

    res_bug = bench.run_naive_baseline(z3_bin, n_pairs=2, timeout_s=10.0, inject_bug=True)
    assert res_bug["rules"] == 4
    assert res_bug["status"] == "sat", f"expected sat on buggy n_pairs=2 baseline, got {res_bug}"


def test_500_rule_cidr_first_match_refactor_equivalence_and_bug():
    bench = _load_bench_module()
    old_eq, new_eq = bench.build_cidr_acl_500(False)
    old_bug, new_bug = bench.build_cidr_acl_500(True)
    assert old_eq != new_eq

    prover = spe.PolicyProver()
    assert prover.diff_policies(old_eq, new_eq, dialect="cidr") == {"status": "equivalent"}

    v_bug = prover.diff_policies(old_bug, new_bug, dialect="cidr")
    assert v_bug["status"] == "non_equivalent"
    assert v_bug["escalation"] is not None
    assert v_bug["regression"] is None
    esc = v_bug["escalation"]
    assert esc["proto"] == 6
    assert 444 <= esc["dst_port"] <= 8443

    eq_ms: list[float] = []
    bug_ms: list[float] = []
    for _ in range(21):
        t0 = time.perf_counter()
        assert prover.diff_policies(old_eq, new_eq, dialect="cidr") == {"status": "equivalent"}
        eq_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        vb = prover.diff_policies(old_bug, new_bug, dialect="cidr")
        bug_ms.append((time.perf_counter() - t1) * 1000.0)
        assert vb["status"] == "non_equivalent"
        assert vb["escalation"] is not None
        assert vb["regression"] is None

    assert _p95(eq_ms) < 300.0, f"500-rule CIDR equiv p95={_p95(eq_ms):.1f} ms >= 300 ms"
    assert _p95(bug_ms) < 300.0, f"500-rule CIDR bug p95={_p95(bug_ms):.1f} ms >= 300 ms"


def test_500_rule_scp_and_k8s_netpol_under_300ms_p95_and_shadowed_100():
    bench = _load_bench_module()
    prover = spe.PolicyProver()

    old_scp, new_scp, id_eq = bench.build_scp_effective_500(False)
    old_scp_b, new_scp_b, id_b = bench.build_scp_effective_500(True)
    assert prover.check_scp([old_scp], id_eq, [new_scp])["classification"] == "equivalent"

    scp_eq_ms: list[float] = []
    scp_bug_ms: list[float] = []
    for _ in range(21):
        t0 = time.perf_counter()
        assert prover.check_scp([old_scp], id_eq, [new_scp])["classification"] == "equivalent"
        scp_eq_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        vb = prover.check_scp([old_scp_b], id_b, [new_scp_b])
        scp_bug_ms.append((time.perf_counter() - t1) * 1000.0)
        assert vb["classification"] == "widened"
        assert vb["widened_witness"] is not None

    assert _p95(scp_eq_ms) < 300.0, f"500-rule SCP equiv p95={_p95(scp_eq_ms):.1f} ms >= 300 ms"
    assert _p95(scp_bug_ms) < 300.0, f"500-rule SCP bug p95={_p95(scp_bug_ms):.1f} ms >= 300 ms"

    np_old_eq, np_new_eq = bench.build_k8s_netpol_500(False)
    np_old_b, np_new_b = bench.build_k8s_netpol_500(True)
    assert prover.check_k8s(np_old_eq, np_new_eq)["classification"] == "equivalent"

    np_eq_ms: list[float] = []
    np_bug_ms: list[float] = []
    for _ in range(21):
        t0 = time.perf_counter()
        assert prover.check_k8s(np_old_eq, np_new_eq)["classification"] == "equivalent"
        np_eq_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        vb = prover.check_k8s(np_old_b, np_new_b)
        np_bug_ms.append((time.perf_counter() - t1) * 1000.0)
        assert vb["classification"] == "widened"
        assert vb["widened_witness"] is not None

    assert _p95(np_eq_ms) < 300.0, f"500-rule K8s NetPol equiv p95={_p95(np_eq_ms):.1f} ms >= 300 ms"
    assert _p95(np_bug_ms) < 300.0, f"500-rule K8s NetPol bug p95={_p95(np_bug_ms):.1f} ms >= 300 ms"

    sh_pol = bench.build_shadowed_100()
    sh_rep = prover.detect_shadowed_rules(sh_pol, dialect="cidr")
    assert sh_rep["total_statements"] == 100
    assert sh_rep["dead_count"] > 0


_BENCH_ROW_PREFIXES = ("| IAM ", "| CIDR ", "| SCP ", "| K8s ", "| Shadowed ")


def test_readme_reports_all_bench_py_cases():
    bench_keys = _bench_py_benchmark_keys()
    assert len(bench_keys) == 11, f"expected 11 benchmark keys in scripts/bench.py, got {bench_keys}"

    readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    bench_rows = [
        line for line in readme_lines
        if line.startswith(_BENCH_ROW_PREFIXES) and "ms`" in line
    ]
    assert len(bench_rows) == len(bench_keys), (
        f"README.md reports {len(bench_rows)} benchmark rows, but scripts/bench.py defines {len(bench_keys)} cases"
    )


def test_svg_plates_use_crate_version_not_commit_sha_and_match_readme():
    cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml)
    assert m_ver is not None, "workspace version missing from Cargo.toml"
    crate_ver = m_ver.group(1)

    bench_keys = _bench_py_benchmark_keys()
    readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    bench_rows = [
        line for line in readme_lines
        if line.startswith(_BENCH_ROW_PREFIXES) and "ms`" in line
    ]
    assert len(bench_rows) == len(bench_keys) == 11, (
        f"expected 11 README benchmark rows matching scripts/bench.py, got {len(bench_rows)}"
    )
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


_PLATE_STOPWORDS = frozenset({
    "the", "and", "for", "with", "not", "all", "per", "from", "into", "see", "via",
    "only", "under", "after", "both", "each", "any", "are", "was", "has", "have",
    "can", "may", "its", "our", "but", "use", "using", "non", "pre", "post", "sub",
    "new", "old", "live", "raw", "full", "true", "false", "that", "this", "when",
    "without", "behind", "across", "every", "single", "host", "method", "mode",
    "light", "dark", "theme", "drawn", "project", "rev", "dwg", "dec", "crate",
    "wire", "pass", "based", "count", "axis", "starts", "mean", "min", "max", "avg",
    "distinct", "subtle", "total", "in", "on", "of", "to", "at", "by", "as", "or",
})


def _split_readme_units(readme: str) -> list[tuple[str, str]]:
    plain = re.sub(r"[`*]", "", readme)
    lines = plain.splitlines()
    units: list[tuple[str, str]] = []
    hdr = ""
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            hdr = ""
            i += 1
            continue
        if line.startswith("|"):
            if i + 1 < len(lines) and re.match(r"^\|[\s:\-|]+\|$", lines[i + 1].strip()):
                hdr = line
                units.append((line, ""))
                i += 2
                continue
            if re.match(r"^\|[\s:\-|]+\|$", line):
                i += 1
                continue
            units.append((line, hdr))
            i += 1
            continue
        hdr = ""
        for part in re.split(r"(?<![A-Z0-9])\.\s+(?=[A-Z0-9(\[])", line):
            part = part.strip()
            if part:
                units.append((part, ""))
        i += 1
    return units


def _find_number_spans(text: str, token: str) -> list[tuple[int, int]]:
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
    return [(m.start(), m.end()) for m in re.finditer(pattern, text)]


def _word_stem_in_text(kw: str, text: str) -> bool:
    k = kw.lower()
    if len(k) <= 4:
        pat = rf"(?<![A-Za-z0-9]){re.escape(k)}(?:e?s)?(?![A-Za-z0-9])"
        return re.search(pat, text, re.IGNORECASE) is not None
    stem = k.rstrip("s")
    if len(stem) >= 6:
        stem = stem[:5]
    pat = rf"(?<![A-Za-z0-9]){re.escape(stem)}[A-Za-z0-9_-]*"
    return re.search(pat, text, re.IGNORECASE) is not None


def _extract_unit_requirement(
    clause: str, rel_start: int, rel_end: int, tok: str
) -> tuple[str, re.Pattern[str]] | None:
    before = clause[:rel_start]
    after = clause[rel_end:]
    if re.search(r"(?:^|[\s(>:×x-])/$", before) and "/" not in tok:
        return (f"/{tok}", re.compile(rf"/{re.escape(tok)}(?![0-9])"))
    if re.search(r"(?<![A-Za-z])exit\s+$", before, re.IGNORECASE):
        return (f"exit {tok}", re.compile(rf"\bexit\s+{re.escape(tok)}\b", re.IGNORECASE))
    if re.search(r"(?<![A-Za-z])n\s*=\s*$", before, re.IGNORECASE):
        return (f"n={tok}", re.compile(rf"\bn\s*=\s*{re.escape(tok)}\b", re.IGNORECASE))
    m_unit = re.match(
        r"^\s*(KiB|MiB|GiB|ms(?![A-Za-z])|us(?![A-Za-z])|µs(?![A-Za-z])|"
        r"B(?![A-Za-z-])|bytes?(?![A-Za-z-])|s(?![A-Za-z])|/s(?![A-Za-z])|"
        r"-bit(?![A-Za-z])|k(?![A-Za-z])|M(?![A-Za-z]))",
        after,
    )
    if m_unit:
        u = m_unit.group(1)
        if u in ("KiB", "MiB", "GiB"):
            return (u, re.compile(rf"(?:\b|\d){re.escape(u)}\b", re.IGNORECASE))
        if u == "ms":
            return ("ms", re.compile(r"(?:\b|\d)ms\b", re.IGNORECASE))
        if u in ("us", "µs"):
            return ("us", re.compile(r"(?:\b|\d)(?:us|µs)\b", re.IGNORECASE))
        if u in ("B", "byte", "bytes"):
            return ("B/bytes", re.compile(r"(?:(?:\b|\d)B(?![A-Za-z-])|\bbytes?(?![A-Za-z-]))"))
        if u in ("s", "/s"):
            return ("s", re.compile(r"(?:(?:\b|\d)s\b|/s\b|\bsec)", re.IGNORECASE))
        if u == "-bit":
            return ("-bit", re.compile(r"(?:-bit\b|\bBitVec\b|\bbits?\b)", re.IGNORECASE))
        if u == "k":
            return ("k", re.compile(r"(?:\d+k\b|\d+,\d{3}\b)", re.IGNORECASE))
        if u == "M":
            return ("M", re.compile(r"\d+(?:\.\d+)?M\b"))
    return None


def _extract_clause_words(text: str) -> list[str]:
    out: list[str] = []
    for w in re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,}", text):
        lw = w.lower().strip("_-")
        if lw in {"ms", "us", "s", "b", "k", "m", "n", "x", "v", "p"}:
            continue
        if len(lw) >= 2 and lw not in _PLATE_STOPWORDS:
            out.append(lw)
    return out


def _is_non_quantity_identifier(line: str, start: int, end: int, tok: str) -> bool:
    before = line[:start]
    after = line[end:]
    if line.strip() in {"1", "2", "3", "4"}:
        return True
    if before.strip() == "" and re.match(r"^(?:\.\s+|\)\s+|\s*/\s+)", after):
        return True
    if re.search(r"·\s*$", before) and re.match(r"^\)\s+", after):
        return True
    if (
        re.search(r"(?:^|[^A-Za-z])(?:RE|UTF-|S|Z|x|CRC-|SHA-|SMT|v|p)$", before)
        and tok in {"1", "2", "3", "8", "32", "50", "64", "86", "95", "99", "256"}
        and "." not in tok
    ):
        return True
    if before.endswith("x86_") and tok == "64":
        return True
    return False


def _split_subclause(line: str, start: int, end: int) -> tuple[str, int, int]:
    left = max((line.rfind(sep, 0, start) for sep in ("·", "|", ";")), default=-1)
    right_cands = [idx for sep in ("·", "|", ";") if (idx := line.find(sep, end)) != -1]
    right = min(right_cands) if right_cands else len(line)
    sub = line[left + 1 : right]
    lead_ws = len(sub) - len(sub.lstrip())
    sub = sub.strip()
    return sub, start - (left + 1) - lead_ws, end - (left + 1) - lead_ws


def _number_matches_readme_context(
    units: list[tuple[str, str]], line: str, start: int, end: int, tok: str
) -> bool:
    sub, rs, re_ = _split_subclause(line, start, end)
    unit_req = _extract_unit_requirement(sub, rs, re_, tok)
    right_words = _extract_clause_words(sub[re_:])[:2]
    left_words = _extract_clause_words(sub[:rs])[-2:]
    local_ctx = right_words + left_words
    if not local_ctx and not (tok.isdigit() and int(tok) <= 9):
        local_ctx = _extract_clause_words(line)
    req_ctx = (
        (right_words[:2] if right_words else left_words[-2:])
        if (tok.isdigit() and int(tok) <= 9)
        else local_ctx
    )

    for body, hdr in units:
        for s_idx, e_idx in _find_number_spans(body, tok):
            win = body[max(0, s_idx - 80) : min(len(body), e_idx + 80)]
            scoped = f"{hdr} {win}" if hdr else win
            if unit_req and not unit_req[1].search(scoped):
                continue
            if req_ctx and not any(_word_stem_in_text(k, scoped) for k in req_ctx):
                continue
            return True
    return False


def _parse_axis_tick_ms(label: str) -> float:
    cleaned = label.strip()
    if cleaned.endswith(" ms"):
        cleaned = cleaned[:-3].strip()
    cleaned = cleaned.replace(",", "")
    assert re.fullmatch(r"\d+(?:\.\d+)?", cleaned), f"invalid axis tick: {label!r}"
    return float(cleaned)


def test_architecture_plates_numbers_and_figures_match_readme():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_units = _split_readme_units(readme)

    plate_num_re = re.compile(
        r"\d+(?:,\d{3})*\s*/\s*\d+(?:,\d{3})*|\d+(?:\.\d+){2,3}|\d+(?:,\d{3})*(?:\.\d+)?%?"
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
            for m in plate_num_re.finditer(line):
                tok = m.group(0)
                if _is_non_quantity_identifier(line, m.start(), m.end(), tok):
                    continue
                if not _number_matches_readme_context(readme_units, line, m.start(), m.end(), tok):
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

    assert not missing, f"Plate numbers missing unit/context match in README.md: {missing}"
    assert (
        plate_lines_by_file["assets/smt-pipeline.svg"]
        == plate_lines_by_file["assets/smt-pipeline-dark.svg"]
    )
    # Negative self-checks: stray "0" or unstated numbers must NOT pass.
    assert not _number_matches_readme_context(readme_units, "0 external network calls", 0, 1, "0")
    assert not _number_matches_readme_context(readme_units, "0 widgets", 0, 1, "0")
    assert not _number_matches_readme_context(readme_units, "987654 ms latency", 0, 6, "987654")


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


