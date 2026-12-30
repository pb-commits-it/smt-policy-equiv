# smt-policy-equiv

Decidable SMT-LIB 2.6 compiler and equivalence prover (`policy-prove` CLI + `smt_policy_equiv` Python SDK) for **AWS IAM JSON**, **Envoy v3 HTTP RBAC**, and **stateless IPv4/IPv6 CIDR firewall rulesets**.

Lowers multi-dialect access policies into quantifier-free 128-bit bitvectors (`QF_BV`) and regular-language string constraints (`QF_SLIA` `RegLan`), proves `Auth(P_new, r) XOR Auth(P_old, r)` under `300 ms` p95 on 500-rule refactors (release build, warm solver), and round-trip checks every `SAT` witness through an independent, zero-SMT Rust evaluator (`eval_concrete`) before emitting a counterexample.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/smt-pipeline-dark.svg">
  <img alt="smt-policy-equiv verification pipeline and measured 500-rule CPU latency" src="assets/smt-pipeline.svg" width="100%">
</picture>

## Why Policy Refactoring Breaks Quietly

Unit tests check requests an author remembered to write. Subtle privilege escalations hide in the complement of what was tested:

- **`NotResource` bucket-root leaks:** rewriting `Allow` + `Deny arn:aws:s3:::prod-data/secrets/*` with `NotResource` leaves the exact prefix root `arn:aws:s3:::prod-data/secrets` permitted.
- **Three-valued `StringNotLike` / `Null` missing-tag bypasses:** in AWS IAM, negated condition operators (`StringNotLike`, `StringNotEquals`, `NotIpAddress`) evaluate to `true` when the context key is absent; dropping a `Null: false` presence guard from an `Allow` statement permits untagged requests.
- **Dual-stack IPv4/IPv6 mismatches:** canonical IPv4-mapped IPv6 (`::ffff:192.0.2.0/120` == `192.0.2.0/24`) and IPv4-only `0.0.0.0/0` deny guards leave native IPv6 ranges unblocked.
- **Envoy `not_rule` path boundaries and `first_match` ACL shadowing:** adding a trailing slash to `/api/admin/` re-exposes `/api/admin`; reordering a `/32` deny beneath a `/24` allow silently shadows the host block.

`smt-policy-equiv` proves equivalence exhaustively across the entire request domain or synthesizes a concrete request tuple `(principal, action, resource, source_ip, dst_port, proto, context)` verified by `eval_concrete`.

## Architecture & Formal Semantics

### Exact Effective-Access Semantics

- **IAM & Envoy RBAC (`ExplicitDenyOverrides`):**
  `Auth(P, r) := (OR_{s in Allows} match(s, r)) AND NOT (OR_{d in Denies} match(d, r))`
- **CIDR Firewall ACLs (`FirstMatch`):**
  Linear-size nested `(ite match(r_0) eff_0 (ite match(r_1) eff_1 ... default))`, preserving exact rule order.
- **IPv4/IPv6 Canonicalization:** IPv4 `a.b.c.d/p` embeds at `::ffff:0:0/96` as `(_ BitVec 128)` with prefix length `96 + p`. Non-nibble masks split at 4-bit boundaries so `/24` parents and `/25../27` subnets share bitvector atoms via CSE.
- **Case-Folding Soundness:** IAM `Action`/`NotAction` globs and `*IgnoreCase` matchers compile to explicit ASCII case-insensitive `(re.union (str.to_re "a") (str.to_re "A"))` regular languages, matching `eval_concrete` character-for-character.
- **Two-Level Lazy CEGAR + Unified `RegLan` Oracle:** Unfactored monolithic `str.in_re` + `bvand` encodings take `50.13 ms` at `50` statements and `2,362.57 ms` at `500` statements (`scripts/bench.py --include-baseline`), ~90× slower than `policy-smt`'s `26.18 ms` p95 on the same 500-statement IAM+CIDR refactor. `policy-smt` coalesces shared prefixes into compressed `PrefixTrie` `re.union` terms, solves propositional/`QF_BV` abstractions first over a persistent warm `z3 -smt2 -in` pipe (zero C++ FFI), and checks only minimal-implicant active string constraints via unified `(re.inter domain pos... (re.comp (re.union neg...)))`.
- **Mandatory Soundness Self-Check:** Every `SAT` model from Z3 is evaluated by `policy_ir::eval::eval_concrete`. Any disagreement between Z3 and the concrete Rust interpreter halts with `InternalSoundnessError` (`exit 3`).
- **Fail-Closed Parsing (`exit 2`) & Typed Context Contract:** Unsupported IAM operators (`DateGreaterThan`, `ForAllValues:*`), IAM policy variables (`${...}` in values or condition keys), Envoy `safe_regex`, unknown schema fields, Unicode scalars above SMT-LIB 2.6's `U+2FFFF` string alphabet ceiling, conflicting context key types across compared policies, and inputs exceeding safety bounds (`16 MiB`, `4,096` statements, `64` nesting depth, `64` wildcards per glob) are rejected explicitly rather than approximated. Each context key holds a single inferred sort (`String`, `Int` bounded to signed 64-bit `i64`, `Bool`, or `Ip`), and `Z3Solver` enforces a hard wall-clock deadline (`--timeout-ms` / `PolicyProver(timeout_ms=...)`).
- **Modeled Dialect Scope:** `ArnLike`/`ArnEquals` compile as case-sensitive globs; Envoy `url_path` and `:path` share the request `resource` field; AWS account-ID principals are matched as literal strings (not implicitly aliased to `arn:aws:iam::<id>:root`).

## Quickstart

### Prerequisites

- Rust `1.85+` and `z3` on `PATH` (or `Z3_BIN=/path/to/z3`)
- Python `3.12+` and `maturin` for the Python SDK (`smt_policy_equiv`)

### CLI (`policy-prove`)

```bash
cargo build --release -p policy-cli

# Prove equivalence (text, json, or SARIF 2.1.0)
./target/release/policy-prove diff --dialect iam \
  tests/trophy_regressions/01_iam_not_resource_bucket_root/old.json \
  tests/trophy_regressions/01_iam_not_resource_bucket_root/new.json \
  --format sarif

# Check whether a candidate policy stays within a permission boundary
./target/release/policy-prove subsumes --dialect cidr candidate.json boundary.json --format json

# Audit a single policy for unreachable, shadowed, or redundant rules
./target/release/policy-prove audit --dialect iam policy.json

# Emit standalone SMT-LIB 2.6 script directly to stdout
./target/release/policy-prove emit-smt2 --dialect iam old.json new.json > query.smt2
```

**Exit codes:** `0` `Equivalent` / `Subsumes` / clean audit · `1` `NonEquivalent` / `NotSubsumed` / audit findings · `2` parse/schema/I/O error · `3` internal soundness check failure.

### Python SDK (`smt_policy_equiv`)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install maturin pytest
maturin develop --release -m crates/policy-py/Cargo.toml
```

```python
import smt_policy_equiv as spe

verdict = spe.diff_policies(old_json, new_json, dialect="iam")
# {"status": "equivalent"} or {"status": "non_equivalent", "escalation": {...}, "regression": ...}

prover = spe.PolicyProver()  # Reuses a persistent warm Z3 session across calls (releases GIL)
sub = prover.check_subsumes(candidate_json, boundary_json, dialect="cidr")
findings = spe.audit_policy(envoy_json, dialect="envoy")
smt2_script = spe.emit_smtlib2(old_json, new_json, dialect="iam")
```

## Cloud-Security Trophy Corpus

All 6 fixtures under `tests/trophy_regressions/` are verified end-to-end in `tests/test_bench_500_rules.py`:

| Fixture | Dialect | Concrete Witness Synthesized & Verified (`eval_concrete`) |
|---|---|---|
| `01_iam_not_resource_bucket_root` | `iam` | `action="S3:GETOBJECT"`, `resource="arn:aws:s3:::prod-data/secrets"` |
| `02_iam_string_not_like_missing_tag` | `iam` | `action="S3:PUTOBJECT"`, `resource="arn:aws:s3:::finance-ledger/"`, `context={}` |
| `03_iam_ipv6_mapped_dual_stack_bypass` | `iam` | `resource="arn:aws:s3:::internal-artifacts/"`, `source_ip="ffff:ffff:ffff:ffff:ffff:0:3fff:fd00"` |
| `04_iam_not_action_service_leak` | `iam` | `action=""` (outside `s3:Put*`/`s3:Delete*`), `resource="arn:aws:s3:::analytics-lake/"` |
| `05_envoy_not_rule_path_normalization` | `envoy` | `resource="/api/admin"` (trailing-slash bypass of `not_rule` `/api/admin/`) |
| `06_cidr_first_match_rule_reorder` | `cidr` | `source_ip="192.0.2.5"`, `dst_port=443`, `proto=6` (shadowed `/32` deny) |

## Measured CPU Performance & Differential Fuzzing

Recorded on Linux `x86_64` (`smt-policy-equiv` `v0.1.0`, Z3 `5.4.1`, Rust `1.100.1` / release, MSRV `1.85.0` verified, Python `3.12.12`, CPU-only; GPU: not measured) via `scripts/bench.py --include-baseline` (`n = 21` warm iterations per case; single-shot Z3 invocation for the naive baseline):

| Benchmark (`500` statements) | Verdict | Min | p50 | p95 | Max |
|---|---|---:|---:|---:|---:|
| IAM 500-rule trie refactor (500 → 5 regional) | `equivalent` | `30.12 ms` | `42.57 ms` | **`52.24 ms`** | `56.88 ms` |
| IAM 500-rule trie refactor (500 → 5 regional, rule-499 leak) | `non_equivalent` | `30.15 ms` | `40.07 ms` | **`47.36 ms`** | `48.05 ms` |
| IAM + CIDR 500-rule `/24 → 2×/25` split | `equivalent` | `19.48 ms` | `23.79 ms` | **`26.18 ms`** | `26.37 ms` |
| IAM + CIDR 500-rule `/24 → 2×/25` split (bug) | `non_equivalent` | `27.12 ms` | `34.39 ms` | **`40.49 ms`** | `44.58 ms` |
| CIDR 500-rule first-match `/24 → 2×/25` split | `equivalent` | `25.45 ms` | `32.92 ms` | **`37.67 ms`** | `39.29 ms` |
| CIDR 500-rule first-match `/24 → 2×/25` split (bug) | `non_equivalent` | `56.71 ms` | `70.26 ms` | **`85.74 ms`** | `94.84 ms` |
| Naive unfactored `str.in_re` + `bvand` baseline (`500` statements, single-shot) | `unsat` | `2,362.57 ms` | — | — | — |

- **Differential fuzzing (`crates/policy-smt/tests/differential_fuzz.rs`):** `10,000` `proptest`-generated random policy pairs (`2,000` IAM basic, `2,000` IAM conditions, `2,000` Envoy RBAC, `2,000` CIDR ACL, `2,000` diff + subsumes) checked across `144` concrete boundary probes per `Equivalent` verdict and `eval_concrete` round-trip per `NonEquivalent` witness — **`0` false counterexamples, `0` unsound equivalences** (`46.6 s` total).

## Verification

```bash
./scripts/verify.sh && ./scripts/security.sh
```

- `./scripts/verify.sh` runs `cargo fmt --check`, `cargo clippy -D warnings` (MSRV `1.85.0` and default toolchain), `cargo test --workspace --locked --release` (including the 10,000-pair differential fuzzer and soundness regressions), and builds + tests the PyO3 Python SDK via `maturin` and `pytest`. It fails non-zero by default if `z3`, MSRV `1.85.0`, or Python `maturin`/`pytest` are missing; pass `--allow-partial` to run available non-Z3/partial checks (prints `PARTIAL CHECKS PASSED`).
- `./scripts/security.sh` installs SHA-256-pinned scanners and runs `gitleaks dir`, `gitleaks git`, `cargo-audit`, and `pip-audit -r requirements-dev.txt --strict`.

```bash
# Reproduce the 500-rule CPU latency benchmark (pass --include-baseline for the unfactored comparator)
python3 scripts/bench.py
```

## License

MIT License — Copyright (c) 2026 Paul E. Bergeron. See [LICENSE](LICENSE).

Bundled WOFF2 font binaries embedded in `assets/smt-pipeline.svg` and `assets/smt-pipeline-dark.svg` are licensed under their respective upstream font licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
