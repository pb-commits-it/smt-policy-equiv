#!/usr/bin/env bash
set -euo pipefail

OFFLINE=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --offline)
      OFFLINE=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/security.sh [--offline] [-h|--help]

Runs SHA-256-pinned secret scanning (gitleaks dir + git), RustSec audit
(cargo-audit), and strict Python dependency audit (pip-audit).
Pass --offline to use only pre-cached binaries and local advisory databases
without outbound network requests.
EOF
      exit 0
      ;;
    *)
      echo "[security] ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

BIN_DIR="${ROOT}/.toolchain/bin"
mkdir -p "${BIN_DIR}"
export PATH="${BIN_DIR}:${HOME}/.cargo/bin:${HOME}/.local/bin:${PATH}"

GITLEAKS_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_BIN_SHA="88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509"
CARGO_AUDIT_SHA="4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811"
CARGO_AUDIT_BIN_SHA="ae133cc7bdfc6d61d1f9d000da3259423f1a232e6275e9ade45b4b4c67207b64"

TMP_DIRS=()
cleanup() {
  for d in "${TMP_DIRS[@]:-}"; do
    if [ -n "${d}" ] && [ -d "${d}" ]; then
      rm -rf "${d}"
    fi
  done
}
trap cleanup EXIT

bin_hash_matches() {
  [ -x "$1" ] && printf '%s  %s\n' "$2" "$1" | sha256sum --strict -c - >/dev/null 2>&1
}

ensure_gitleaks() {
  local bin="${BIN_DIR}/gitleaks"
  if bin_hash_matches "${bin}" "${GITLEAKS_BIN_SHA}"; then
    return 0
  fi
  if [ "${OFFLINE}" -eq 1 ]; then
    echo "[security] ERROR: cached pinned gitleaks binary missing at ${bin} in --offline mode" >&2
    return 1
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("${tmp}")
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${tmp}/gitleaks.tgz" \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
  printf '%s  %s\n' "${GITLEAKS_SHA}" "${tmp}/gitleaks.tgz" | sha256sum --strict -c - >/dev/null
  local member
  member="$(tar -tzf "${tmp}/gitleaks.tgz" | grep -E '(^|/)gitleaks$' | head -n 1)"
  if [ -z "${member}" ]; then
    echo "gitleaks binary not found in archive" >&2
    return 1
  fi
  tar -xzf "${tmp}/gitleaks.tgz" -O "${member}" > "${tmp}/gitleaks"
  chmod +x "${tmp}/gitleaks"
  bin_hash_matches "${tmp}/gitleaks" "${GITLEAKS_BIN_SHA}"
  mv -f "${tmp}/gitleaks" "${bin}"
}

ensure_cargo_audit() {
  local bin="${BIN_DIR}/cargo-audit"
  if bin_hash_matches "${bin}" "${CARGO_AUDIT_BIN_SHA}"; then
    return 0
  fi
  if [ "${OFFLINE}" -eq 1 ]; then
    echo "[security] ERROR: cached pinned cargo-audit binary missing at ${bin} in --offline mode" >&2
    return 1
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("${tmp}")
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${tmp}/cargo-audit.tgz" \
    "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz"
  printf '%s  %s\n' "${CARGO_AUDIT_SHA}" "${tmp}/cargo-audit.tgz" | sha256sum --strict -c - >/dev/null
  local member
  member="$(tar -tzf "${tmp}/cargo-audit.tgz" | grep -E '(^|/)cargo-audit$' | head -n 1)"
  if [ -z "${member}" ]; then
    echo "cargo-audit binary not found in archive" >&2
    return 1
  fi
  tar -xzf "${tmp}/cargo-audit.tgz" -O "${member}" > "${tmp}/cargo-audit"
  chmod +x "${tmp}/cargo-audit"
  bin_hash_matches "${tmp}/cargo-audit" "${CARGO_AUDIT_BIN_SHA}"
  mv -f "${tmp}/cargo-audit" "${bin}"
}

echo "[security] Ensure pinned gitleaks + cargo-audit"
ensure_gitleaks
ensure_cargo_audit

echo "[security] Secret scan (gitleaks dir + git)"
gitleaks dir --redact --exit-code 1 --no-banner .
gitleaks git --redact --exit-code 1 --no-banner .

echo "[security] RustSec dependency audit (cargo-audit)"
if [ "${OFFLINE}" -eq 1 ]; then
  cargo-audit audit --no-fetch
else
  cargo-audit audit
fi

echo "[security] Python dependency audit (pip-audit)"
if [ "${OFFLINE}" -eq 1 ]; then
  echo "[security] WARN: skipping network-bound pip-audit in --offline mode" >&2
  echo "[security] OFFLINE CHECKS PASSED"
  exit 0
fi
if command -v uv >/dev/null 2>&1 && command -v uvx >/dev/null 2>&1; then
  audit_tmp="$(mktemp -d)"
  TMP_DIRS+=("${audit_tmp}")
  uv pip compile --quiet --no-header --no-annotate --python-version 3.12 -o "${audit_tmp}/audit-reqs.txt" "${ROOT}/requirements-dev.txt"
  uvx --python 3.12 --from pip-audit==2.10.1 pip-audit --progress-spinner off --disable-pip --no-deps -r "${audit_tmp}/audit-reqs.txt" --strict
else
  audit_tmp="$(mktemp -d)"
  TMP_DIRS+=("${audit_tmp}")
  python3 -m venv "${audit_tmp}/venv"
  "${audit_tmp}/venv/bin/pip" install --quiet --no-cache-dir pip-audit==2.10.1
  "${audit_tmp}/venv/bin/pip-audit" --progress-spinner off -r "${ROOT}/requirements-dev.txt" --strict
fi

echo "[security] ALL CHECKS PASSED"
