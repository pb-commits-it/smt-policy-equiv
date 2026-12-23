#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PWD/.toolchain/bin:$PATH"

echo "[verify] rustfmt check (1.85.0 + default)"
if rustup toolchain list 2>/dev/null | grep -q '^1\.85\.0'; then
  cargo +1.85.0 fmt --all -- --check
  echo "[verify] clippy check (MSRV 1.85.0)"
  cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings
fi

cargo fmt --all -- --check
echo "[verify] clippy check (default toolchain)"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "[verify] cargo test --workspace --locked"
cargo test --workspace --locked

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
