"""Pure-offline repository hygiene and documentation-parity tests.

Runs without Z3 or compiled Rust/Python extensions so static invariants can be
verified in any clean checkout.
"""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import re
import shutil
import stat
import subprocess
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _extract_rust_array_len(func_body: str, var_name: str) -> int:
    m = re.search(rf"\blet\s+{re.escape(var_name)}\s*=\s*\[(.*?)\];", func_body, re.DOTALL)
    assert m is not None, f"could not locate `let {var_name} = [...];` in boundary_probes()"
    inner = m.group(1)
    # Count top-level comma-separated items (respecting nested parens/quotes).
    items = 0
    depth = 0
    in_str = False
    token_seen = False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_str:
            if ch == "\\" and i + 1 < len(inner):
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
                token_seen = True
            elif ch in "([{":
                depth += 1
                token_seen = True
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                if token_seen:
                    items += 1
                    token_seen = False
            elif not ch.isspace():
                token_seen = True
        i += 1
    if token_seen:
        items += 1
    return items


def test_readme_boundary_probe_count_matches_rust_generator():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    m_readme = re.search(r"checked across `(\d+)` concrete boundary probes", readme)
    assert m_readme is not None, "README.md missing boundary probe count claim"
    readme_count = int(m_readme.group(1))

    common_rs = (REPO_ROOT / "crates/policy-smt/tests/common/mod.rs").read_text(encoding="utf-8")
    m_const = re.search(r"pub\s+const\s+EXPECTED_BOUNDARY_PROBES\s*:\s*usize\s*=\s*(\d+)\s*;", common_rs)
    assert m_const is not None, "crates/policy-smt/tests/common/mod.rs missing EXPECTED_BOUNDARY_PROBES"
    expected_const = int(m_const.group(1))

    m_fn = re.search(r"pub\s+fn\s+boundary_probes\s*\(\)\s*->\s*Vec<ConcreteRequest>\s*\{(.*)", common_rs, re.DOTALL)
    assert m_fn is not None, "boundary_probes() not found in crates/policy-smt/tests/common/mod.rs"
    fn_body = m_fn.group(1)

    n_ips = _extract_rust_array_len(fn_body, "ips")
    n_actions = _extract_rust_array_len(fn_body, "actions")
    n_resources = _extract_rust_array_len(fn_body, "resources")
    generated_count = n_resources * n_actions * n_ips

    assert expected_const == generated_count, (
        f"EXPECTED_BOUNDARY_PROBES ({expected_const}) != "
        f"{n_resources} * {n_actions} * {n_ips} ({generated_count})"
    )
    assert readme_count == generated_count, (
        f"README.md claims {readme_count} boundary probes, but boundary_probes() generates {generated_count}"
    )


def test_rust_300ms_test_name_matches_assertion():
    src = (REPO_ROOT / "crates/policy-smt/tests/solver_audit_and_cegar.rs").read_text(encoding="utf-8")
    fn_matches = list(re.finditer(r"fn\s+([A-Za-z0-9_]*_under_300ms[A-Za-z0-9_]*)\s*\(\)\s*\{", src))
    assert fn_matches, "expected a *_under_300ms* test function in solver_audit_and_cegar.rs"

    for m in fn_matches:
        fn_name = m.group(1)
        start = m.end()
        depth = 1
        idx = start
        while idx < len(src) and depth > 0:
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
            idx += 1
        body = src[start : idx - 1]
        assert re.search(r"assert!\s*\([^;]*<\s*1000\b", body) is None, (
            f"{fn_name} claims under_300ms in its name but asserts `< 1000`"
        )
        assert "#[cfg(not(debug_assertions))]" in body, (
            f"{fn_name} must enforce release-mode 300 ms p95 under #[cfg(not(debug_assertions))]"
        )
        lt300_asserts = re.findall(r"assert!\s*\([^;]*<\s*300\b", body)
        assert len(lt300_asserts) >= 2, (
            f"{fn_name} must assert `< 300` on both equiv and bug cases (found {len(lt300_asserts)})"
        )
        # Ensure an actual warm-up solve precedes timing (tolerant of rustfmt line wraps).
        first_instant = body.find("Instant::now()")
        m_diff = re.search(r"solver\s*\.\s*diff_policies\s*\(", body)
        assert m_diff is not None and 0 <= m_diff.start() < first_instant, (
            f"{fn_name} must execute a warm-up solver.diff_policies() call before Instant::now()"
        )


def _extract_svg_font_faces(svg_path: pathlib.Path) -> list[tuple[str, bytes]]:
    text = svg_path.read_text(encoding="utf-8")
    faces: list[tuple[str, bytes]] = []
    for block in re.findall(r"@font-face\s*\{([^}]+)\}", text):
        m_fam = re.search(r"font-family\s*:\s*['\"]([^'\"]+)['\"]", block)
        m_b64 = re.search(r"data:font/woff2;base64,([A-Za-z0-9+/=]+)", block)
        assert m_fam is not None and m_b64 is not None, f"malformed @font-face in {svg_path}"
        raw = base64.b64decode(m_b64.group(1))
        assert raw[:4] == b"wOF2", f"embedded font in {svg_path} missing wOF2 header"
        faces.append((m_fam.group(1), raw))
    return faces


def test_third_party_font_notices_and_woff2_hashes_pinned():
    notices_path = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    assert notices_path.is_file(), "THIRD_PARTY_NOTICES.md must exist at repository root"
    notices = notices_path.read_text(encoding="utf-8")
    assert "SIL OPEN FONT LICENSE Version 1.1" in notices, "THIRD_PARTY_NOTICES.md missing verbatim SIL OFL 1.1"
    assert re.search(r"\b\d+\.\d+\.\d+\.\d+\b", notices) is None, (
        "THIRD_PARTY_NOTICES.md must not contain 4-part dotted version strings"
    )

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "THIRD_PARTY_NOTICES.md" in readme, "README.md must link to THIRD_PARTY_NOTICES.md"

    light_faces = _extract_svg_font_faces(REPO_ROOT / "assets/smt-pipeline.svg")
    dark_faces = _extract_svg_font_faces(REPO_ROOT / "assets/smt-pipeline-dark.svg")
    assert len(light_faces) >= 2, "expected at least 2 embedded WOFF2 font faces"
    assert light_faces == dark_faces, "light and dark SVG plates must embed identical WOFF2 font blobs"

    has_plex = False
    for family, raw in light_faces:
        sha = hashlib.sha256(raw).hexdigest()
        assert family in notices, f"font family {family!r} missing from THIRD_PARTY_NOTICES.md"
        assert sha in notices, f"WOFF2 SHA-256 {sha} ({family}) missing from THIRD_PARTY_NOTICES.md"
        if "plex" in family.lower():
            has_plex = True

    if has_plex:
        assert "@ibm/plex-mono@" in notices, (
            "THIRD_PARTY_NOTICES.md must record exact upstream IBM Plex Mono release tag"
        )
        assert "IBMPlexMono-Regular-Latin1.woff2" in notices
        assert "IBMPlexMono-SemiBold-Latin1.woff2" in notices


def test_svg_plates_strict_xml_and_no_external_urls():
    for rel_svg in ("assets/smt-pipeline.svg", "assets/smt-pipeline-dark.svg"):
        svg_text = (REPO_ROOT / rel_svg).read_text(encoding="utf-8")
        # Strict XML 1.0 parse (rejects malformed comments, unescaped entities, broken tags).
        root = ET.fromstring(svg_text)
        assert root.tag == "{http://www.w3.org/2000/svg}svg"

        stripped = svg_text.replace('xmlns="http://www.w3.org/2000/svg"', "")
        assert "http://" not in stripped and "https://" not in stripped, (
            f"{rel_svg} must not reference external http(s) URLs"
        )
        assert "<link" not in svg_text.lower(), f"{rel_svg} must not contain <link> elements"
        assert "@import" not in svg_text.lower(), f"{rel_svg} must not contain CSS @import rules"
        for url_target in re.findall(r"url\(([^)]+)\)", svg_text):
            cleaned = url_target.strip().strip("'\"")
            assert cleaned.startswith("#") or cleaned.startswith("data:font/woff2;base64,"), (
                f"{rel_svg} contains disallowed url() target: {cleaned!r}"
            )


def _make_isolated_verify(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    iso_repo = tmp_path / "repo"
    iso_scripts = iso_repo / "scripts"
    iso_scripts.mkdir(parents=True)
    verify_dst = iso_scripts / "verify.sh"
    shutil.copy2(REPO_ROOT / "scripts/verify.sh", verify_dst)
    verify_dst.chmod(verify_dst.stat().st_mode | stat.S_IXUSR)

    iso_bin = tmp_path / "bin"
    iso_bin.mkdir()
    for tool in ("bash", "dirname", "grep", "cat", "env", "sha256sum", "rm"):
        src = shutil.which(tool)
        assert src is not None, f"missing POSIX utility {tool}"
        os.symlink(src, iso_bin / tool)

    cargo_log = tmp_path / "cargo.log"
    stub_cargo = iso_bin / "cargo"
    stub_cargo.write_text(
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> {str(cargo_log)!r}\nexit 0\n",
        encoding="utf-8",
    )
    stub_cargo.chmod(0o755)

    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    return iso_repo, verify_dst, iso_bin, empty_home


def _add_stub_rustup_msrv(iso_bin: pathlib.Path) -> None:
    stub = iso_bin / "rustup"
    stub.write_text(
        "#!/usr/bin/env bash\necho '1.85.0-x86_64-unknown-linux-gnu'\nexit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)


def _add_stub_z3(iso_bin: pathlib.Path) -> pathlib.Path:
    stub = iso_bin / "z3"
    stub.write_text(
        "#!/usr/bin/env bash\necho 'Z3 version 5.4.1 - 64 bit'\nexit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


def test_verify_sh_fails_closed_on_missing_msrv(tmp_path: pathlib.Path):
    iso_repo, verify_dst, iso_bin, empty_home = _make_isolated_verify(tmp_path)
    env = {
        "PATH": str(iso_bin),
        "HOME": str(empty_home),
        "Z3_BIN": "/nonexistent/z3",
    }

    p_strict = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst)],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_strict.returncode != 0
    assert "MSRV 1.85.0" in p_strict.stderr
    assert "ALL CHECKS PASSED" not in p_strict.stdout

    p_partial = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst), "--allow-partial"],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_partial.returncode == 0, f"--allow-partial failed:\n{p_partial.stdout}\n{p_partial.stderr}"
    assert "PARTIAL CHECKS PASSED" in p_partial.stdout
    assert "msrv-1.85.0" in p_partial.stdout
    assert "ALL CHECKS PASSED" not in p_partial.stdout

    p_bad = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst), "--bogus-flag"],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_bad.returncode == 2

    p_help = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst), "--help"],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_help.returncode == 0
    assert "--allow-partial" in p_help.stdout


def test_verify_sh_fails_closed_on_missing_z3(tmp_path: pathlib.Path):
    iso_repo, verify_dst, iso_bin, empty_home = _make_isolated_verify(tmp_path)
    _add_stub_rustup_msrv(iso_bin)
    env = {
        "PATH": str(iso_bin),
        "HOME": str(empty_home),
        "Z3_BIN": "/nonexistent/z3",
    }

    p_strict = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst)],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_strict.returncode != 0
    assert "z3 binary not found" in p_strict.stderr
    assert "ALL CHECKS PASSED" not in p_strict.stdout

    p_partial = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst), "--allow-partial"],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_partial.returncode == 0, f"--allow-partial failed:\n{p_partial.stdout}\n{p_partial.stderr}"
    assert "PARTIAL CHECKS PASSED" in p_partial.stdout
    assert "z3-workspace-tests" in p_partial.stdout
    assert "python-sdk-z3" in p_partial.stdout
    cargo_calls = (tmp_path / "cargo.log").read_text(encoding="utf-8")
    assert "test -p policy-ir --locked --release" in cargo_calls


def test_verify_sh_fails_closed_on_missing_venv(tmp_path: pathlib.Path):
    # Subcase A: neither uv nor python3 available
    iso_repo, verify_dst, iso_bin, empty_home = _make_isolated_verify(tmp_path / "no_py")
    _add_stub_rustup_msrv(iso_bin)
    stub_z3 = _add_stub_z3(iso_bin)
    env = {
        "PATH": str(iso_bin),
        "HOME": str(empty_home),
        "Z3_BIN": str(stub_z3),
    }

    p_strict = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst)],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_strict.returncode != 0
    assert ".venv/bin/maturin" in p_strict.stderr
    assert "ALL CHECKS PASSED" not in p_strict.stdout

    p_partial = subprocess.run(
        [str(iso_bin / "bash"), str(verify_dst), "--allow-partial"],
        cwd=iso_repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_partial.returncode == 0, f"--allow-partial failed:\n{p_partial.stdout}\n{p_partial.stderr}"
    assert "PARTIAL CHECKS PASSED" in p_partial.stdout
    assert "python-sdk" in p_partial.stdout

    # Subcase B: offline provisioning failure (python3 -m venv fails) degrades cleanly under --allow-partial
    iso_repo2, verify_dst2, iso_bin2, empty_home2 = _make_isolated_verify(tmp_path / "offline_py")
    _add_stub_rustup_msrv(iso_bin2)
    stub_z3_2 = _add_stub_z3(iso_bin2)
    stub_py = iso_bin2 / "python3"
    stub_py.write_text("#!/usr/bin/env bash\necho 'offline venv failure' >&2\nexit 1\n", encoding="utf-8")
    stub_py.chmod(0o755)
    env2 = {
        "PATH": str(iso_bin2),
        "HOME": str(empty_home2),
        "Z3_BIN": str(stub_z3_2),
    }

    p_off_strict = subprocess.run(
        [str(iso_bin2 / "bash"), str(verify_dst2)],
        cwd=iso_repo2,
        env=env2,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_off_strict.returncode != 0
    assert "ALL CHECKS PASSED" not in p_off_strict.stdout

    p_off_partial = subprocess.run(
        [str(iso_bin2 / "bash"), str(verify_dst2), "--allow-partial"],
        cwd=iso_repo2,
        env=env2,
        text=True,
        capture_output=True,
        check=False,
    )
    assert p_off_partial.returncode == 0, (
        f"offline venv failure must degrade cleanly under --allow-partial:\n"
        f"{p_off_partial.stdout}\n{p_off_partial.stderr}"
    )
    assert "PARTIAL CHECKS PASSED" in p_off_partial.stdout
    assert "python-sdk" in p_off_partial.stdout


BLOCKED_TRAILER_DIGESTS = frozenset({
    "7813670ff886c2f9397c151cf25b097663b3b1edda5c403ebf162982972b2c8e",
})
HOME_PATH_PATTERNS = (
    re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+/"),
    re.compile(r"[A-Za-z]:\\(?:Users|home)\\[A-Za-z0-9._-]+\\"),
)
TRAILER_LINE_RE = re.compile(r"(?m)^([A-Za-z][A-Za-z-]*-by):")


def _iter_product_files() -> list[pathlib.Path]:
    if (REPO_ROOT / ".git").exists():
        raw = subprocess.check_output(
            ["git", "ls-files", "-z"],
            cwd=REPO_ROOT,
        )
        return [
            REPO_ROOT / p.decode("utf-8")
            for p in raw.split(b"\x00")
            if p and (REPO_ROOT / p.decode("utf-8")).is_file()
        ]
    skip_dirs = {".git", ".venv", ".toolchain", "target", "__pycache__", ".pytest_cache"}
    out: list[pathlib.Path] = []
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            out.append(pathlib.Path(root) / fname)
    return out


def test_public_repository_hygiene_invariants():
    assert not (REPO_ROOT / ".github").exists(), ".github directory must not exist in this repository"

    tracked = _iter_product_files()
    assert tracked, "expected tracked repository files"
    assert (REPO_ROOT / "tests/test_repo_hygiene.py") in tracked, (
        "hygiene test must scan itself without self-exemption"
    )

    for path in tracked:
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        rel = path.relative_to(REPO_ROOT)
        for pat in HOME_PATH_PATTERNS:
            m = pat.search(text)
            assert m is None, f"absolute local profile path found in {rel}: {m.group(0)!r}"
        for m in TRAILER_LINE_RE.finditer(text):
            digest = hashlib.sha256(m.group(1).lower().encode("utf-8")).hexdigest()
            assert digest not in BLOCKED_TRAILER_DIGESTS, (
                f"disallowed attribution trailer found in {rel}: {m.group(1)!r}"
            )

    if (REPO_ROOT / ".git").exists():
        log_text = subprocess.check_output(
            ["git", "log", "--format=%B"],
            cwd=REPO_ROOT,
            text=True,
        )
        for m in TRAILER_LINE_RE.finditer(log_text):
            digest = hashlib.sha256(m.group(1).lower().encode("utf-8")).hexdigest()
            assert digest not in BLOCKED_TRAILER_DIGESTS, (
                f"disallowed attribution trailer found in git log: {m.group(1)!r}"
            )
