#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export PATH="${HOME}/.cargo/bin:${ROOT}/.toolchain/bin:${HOME}/.local/bin:${PATH}"
if [ -z "${Z3_BIN:-}" ] && [ -x "${ROOT}/.toolchain/bin/z3" ]; then
  export Z3_BIN="${ROOT}/.toolchain/bin/z3"
fi

echo "[verify] rustfmt + clippy (MSRV 1.85.0)"
if command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -q '^1\.85\.0'; then
  cargo +1.85.0 fmt --all -- --check
  cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings
fi

echo "[verify] rustfmt + clippy (default toolchain)"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "[verify] cargo test --workspace --locked --release"
cargo test --workspace --locked --release

if [ ! -x "${ROOT}/.venv/bin/maturin" ] || [ ! -x "${ROOT}/.venv/bin/pytest" ]; then
  if command -v uv >/dev/null 2>&1; then
    echo "[verify] provisioning .venv via uv (Python >=3.12)"
    uv venv --python ">=3.12" "${ROOT}/.venv"
    uv pip install --python "${ROOT}/.venv/bin/python" -r "${ROOT}/requirements-dev.txt"
  elif command -v python3 >/dev/null 2>&1; then
    echo "[verify] provisioning .venv via python3 -m venv"
    python3 -m venv "${ROOT}/.venv"
    "${ROOT}/.venv/bin/pip" install --no-cache-dir -r "${ROOT}/requirements-dev.txt"
  fi
fi

if [ -x "${ROOT}/.venv/bin/maturin" ] && [ -x "${ROOT}/.venv/bin/pytest" ]; then
  echo "[verify] maturin develop --release + pytest"
  VIRTUAL_ENV="${ROOT}/.venv" "${ROOT}/.venv/bin/maturin" develop --release -m crates/policy-py/Cargo.toml --locked
  "${ROOT}/.venv/bin/pytest" -q
fi

echo "[verify] ALL CHECKS PASSED"
