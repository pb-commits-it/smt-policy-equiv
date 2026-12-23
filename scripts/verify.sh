#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PWD/.toolchain/bin:$PATH"
if [ -z "${Z3_BIN:-}" ] && [ -x "$PWD/.toolchain/bin/z3" ]; then
  export Z3_BIN="$PWD/.toolchain/bin/z3"
fi

echo "[verify] rustfmt + clippy (MSRV 1.85.0)"
if rustup toolchain list 2>/dev/null | grep -q '^1\.85\.0'; then
  cargo +1.85.0 fmt --all -- --check
  cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings
fi

echo "[verify] rustfmt + clippy (default toolchain)"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "[verify] cargo test --workspace --locked"
cargo test --workspace --locked

if [ -x "$PWD/.venv/bin/maturin" ] && [ -x "$PWD/.venv/bin/pytest" ]; then
  echo "[verify] maturin develop --release + pytest"
  VIRTUAL_ENV="$PWD/.venv" "$PWD/.venv/bin/maturin" develop --release -m crates/policy-py/Cargo.toml --locked
  "$PWD/.venv/bin/pytest" -q
fi

if command -v gitleaks >/dev/null 2>&1; then
  echo "[verify] gitleaks dir & git"
  gitleaks dir --redact --exit-code 1 --no-banner .
  gitleaks git --redact --exit-code 1 --no-banner .
fi

if command -v cargo-audit >/dev/null 2>&1; then
  echo "[verify] cargo-audit"
  cargo-audit audit
fi

echo "[verify] ALL CHECKS PASSED"
