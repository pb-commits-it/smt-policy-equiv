#!/usr/bin/env bash
set -euo pipefail

ALLOW_PARTIAL=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-partial)
      ALLOW_PARTIAL=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/verify.sh [--allow-partial] [-h|--help]

Runs the full verification suite:
  1. Rust fmt + clippy on MSRV 1.85.0
  2. Rust fmt + clippy on default toolchain
  3. Full Rust workspace release tests (requires z3)
  4. Python SDK build (maturin) + pytest suite (requires z3 + Python >=3.12)

By default, missing prerequisites fail non-zero. Pass --allow-partial to skip
unavailable environment-bound legs (prints PARTIAL CHECKS PASSED).
Set Z3_SHA256=<hex> to enforce SHA-256 verification of the resolved Z3 binary.
EOF
      exit 0
      ;;
    *)
      echo "[verify] ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export PATH="${HOME}/.cargo/bin:${ROOT}/.toolchain/bin:${HOME}/.local/bin:${PATH}"

SKIPPED=()
require_or_skip() {
  local leg="$1"
  local msg="$2"
  if [ "${ALLOW_PARTIAL}" -eq 1 ]; then
    echo "[verify] WARN: skipping ${leg}: ${msg}" >&2
    SKIPPED+=("${leg}")
  else
    echo "[verify] ERROR: ${msg} (pass --allow-partial to skip optional/environment-bound legs)" >&2
    exit 1
  fi
}

if command -v cargo >/dev/null 2>&1; then
  :
else
  echo "[verify] ERROR: cargo not found" >&2
  exit 1
fi

echo "[verify] rustfmt + clippy (MSRV 1.85.0)"
if command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -q '^1\.85\.0'; then
  cargo +1.85.0 fmt --all -- --check
  cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings
else
  require_or_skip "msrv-1.85.0" "Rust MSRV 1.85.0 toolchain not installed"
fi

echo "[verify] rustfmt + clippy (default toolchain)"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

Z3_CMD=""
if [ -n "${Z3_BIN:-}" ]; then
  Z3_CMD="${Z3_BIN}"
elif [ -x "${ROOT}/.toolchain/bin/z3" ]; then
  Z3_CMD="${ROOT}/.toolchain/bin/z3"
  export Z3_BIN="${Z3_CMD}"
else
  Z3_CMD="$(command -v z3 2>/dev/null || true)"
fi

Z3_OK=0
if [ -n "${Z3_CMD}" ] && "${Z3_CMD}" --version >/dev/null 2>&1; then
  if [ -n "${Z3_SHA256:-}" ]; then
    Z3_RESOLVED="${Z3_CMD}"
    if [ ! -f "${Z3_RESOLVED}" ]; then
      Z3_RESOLVED="$(command -v "${Z3_CMD}" 2>/dev/null || true)"
    fi
    if [ -n "${Z3_RESOLVED}" ] && printf '%s  %s\n' "${Z3_SHA256}" "${Z3_RESOLVED}" | sha256sum --strict -c - >/dev/null 2>&1; then
      Z3_OK=1
    else
      echo "[verify] ERROR: Z3 binary SHA-256 mismatch against Z3_SHA256=${Z3_SHA256}" >&2
      exit 1
    fi
  else
    Z3_OK=1
  fi
fi

if [ "${Z3_OK}" -eq 1 ]; then
  echo "[verify] cargo test --workspace --locked --release"
  cargo test --workspace --locked --release
else
  require_or_skip "z3-workspace-tests" "z3 binary not found (set Z3_BIN or install z3 on PATH)"
  echo "[verify] cargo test -p policy-ir --locked --release"
  cargo test -p policy-ir --locked --release
fi

if [ "${Z3_OK}" -eq 0 ]; then
  if [ -x "${ROOT}/.venv/bin/pytest" ]; then
    echo "[verify] offline pytest (tests/test_repo_hygiene.py)"
    "${ROOT}/.venv/bin/pytest" -q tests/test_repo_hygiene.py
  elif command -v pytest >/dev/null 2>&1; then
    echo "[verify] offline pytest (tests/test_repo_hygiene.py)"
    pytest -q tests/test_repo_hygiene.py
  fi
  require_or_skip "python-sdk-z3" "skipping maturin + Z3 pytest suite because z3 is unavailable"
else
  if [ ! -x "${ROOT}/.venv/bin/maturin" ] || [ ! -x "${ROOT}/.venv/bin/pytest" ]; then
    if command -v uv >/dev/null 2>&1; then
      echo "[verify] provisioning .venv via uv (Python >=3.12)"
      if uv venv --python ">=3.12" "${ROOT}/.venv" && uv pip install --python "${ROOT}/.venv/bin/python" -r "${ROOT}/requirements-dev.txt"; then
        :
      else
        echo "[verify] WARN: uv .venv provisioning failed" >&2
        rm -rf "${ROOT}/.venv"
      fi
    elif command -v python3 >/dev/null 2>&1; then
      echo "[verify] provisioning .venv via python3 -m venv"
      if python3 -m venv "${ROOT}/.venv" && "${ROOT}/.venv/bin/pip" install --no-cache-dir -r "${ROOT}/requirements-dev.txt"; then
        :
      else
        echo "[verify] WARN: python3 .venv provisioning failed" >&2
        rm -rf "${ROOT}/.venv"
      fi
    fi
  fi

  if [ -x "${ROOT}/.venv/bin/maturin" ] && [ -x "${ROOT}/.venv/bin/pytest" ]; then
    echo "[verify] maturin develop --release + pytest"
    VIRTUAL_ENV="${ROOT}/.venv" "${ROOT}/.venv/bin/maturin" develop --release -m crates/policy-py/Cargo.toml --locked
    "${ROOT}/.venv/bin/pytest" -q
  else
    require_or_skip "python-sdk" ".venv/bin/maturin and .venv/bin/pytest are missing (install Python >=3.12 + requirements-dev.txt)"
  fi
fi

if [ "${#SKIPPED[@]}" -gt 0 ]; then
  echo "[verify] PARTIAL CHECKS PASSED (skipped: ${SKIPPED[*]})"
else
  echo "[verify] ALL CHECKS PASSED"
fi
