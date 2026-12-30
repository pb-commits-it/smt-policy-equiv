# smt-policy-equiv

Decidable SMT-LIB 2.6 compiler and equivalence prover (`policy-prove` CLI + `smt_policy_equiv` Python SDK) for **AWS IAM JSON**, **AWS Organizations SCPs**, **Envoy v3 HTTP RBAC**, **stateless IPv4/IPv6 CIDR firewall rulesets**, **Kubernetes RBAC (`Role`/`ClusterRole`)**, and **Kubernetes `NetworkPolicy`**.

Lowers multi-dialect access policies into quantifier-free 128-bit bitvectors (`QF_BV`) and regular-language string constraints (`QF_SLIA` `RegLan`), proves `Auth(P_new, r) XOR Auth(P_old, r)` under `300 ms` p95 on 500-rule refactors (release build, warm solver), classifies semantic deltas (`equivalent`, `widened`, `narrowed`, `both`) with canonically minimized witnesses, detects unreachable/shadowed/redundant rules (`POL101..POL106`) with SARIF 2.1.0 output, and round-trip checks every `SAT` witness through an independent, zero-SMT Rust evaluator (`eval_concrete`) before emitting a counterexample.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/smt-pipeline-dark.svg">
  <img alt="smt-policy-equiv verification pipeline and measured 500-rule CPU latency" src="assets/smt-pipeline.svg" width="100%">
</picture>

## Why Policy Refactoring Breaks Quietly

Unit tests check requests an author remembered to write. Subtle privilege escalations and silent lockouts hide in the complement of what was tested:

- **`NotResource` bucket-root leaks:** rewriting `Allow` + `Deny arn:aws:s3:::prod-data/secrets/*` with `NotResource` leaves the exact prefix root `arn:aws:s3:::prod-data/secrets` permitted.
- **Three-valued `StringNotLike` / `Null` missing-tag bypasses:** in AWS IAM, negated condition operators (`StringNotLike`, `StringNotEquals`, `NotIpAddress`) evaluate to `true` when the context key is absent; dropping a `Null: false` presence guard from an `Allow` statement permits untagged requests.
- **Dual-stack IPv4/IPv6 mismatches:** canonical IPv4-mapped IPv6 (`::ffff:192.0.2.0/120` == `192.0.2.0/24`) and IPv4-only `0.0.0.0/0` deny guards leave native IPv6 ranges unblocked.
- **Envoy `not_rule` path boundaries and `first_match` ACL shadowing:** adding a trailing slash to `/api/admin/` re-exposes `/api/admin`; reordering a `/32` deny beneath a `/24` allow silently shadows the host block.
- **AWS SCP implicit-deny lockouts:** detaching `FullAWSAccess` leaves a deny-only SCP whose intersection with member-account identity policies implicitly denies every request.
- **Kubernetes RBAC subresource leaks & `NetworkPolicy` peer `AND`/`OR` splits:** adding `pods/exec` or `*/exec` escalates read-only pod viewers to interactive shell access, while splitting a single `NetworkPolicy` `from` peer entry (`namespaceSelector` AND `podSelector`) into two list items turns conjunction into disjunction (`OR`).

`smt-policy-equiv` proves equivalence exhaustively across the entire request domain or synthesizes a canonical concrete request tuple `(principal, action, resource, source_ip, dst_port, proto, context)` verified by `eval_concrete`.

## Architecture & Formal Semantics

### Exact Effective-Access Semantics

- **IAM, SCP, Envoy RBAC & Kubernetes (`ExplicitDenyOverrides`):**
  `Auth(P, r) := (OR_{s in Allows} match(s, r)) AND NOT (OR_{d in Denies} match(d, r))`
- **AWS Organizations SCP Effective Intersection (`Root -> OU -> Account -> Identity`):**
  Within each OU layer `L`, attached SCPs union their Allows and Denies; across all layers and the member-account identity policy, effective access requires an Allow at every layer plus an identity Allow with zero matching explicit Denies (`scp[L][P]:<sid>` and `identity:<sid>`). Supports modern expanded SCP syntax (`Condition`, resource ARNs, `NotAction`/`NotResource`) while rejecting `Principal`/`NotPrincipal` fail-closed. *Scope:* models member-account IAM principals; AWS runtime SCP exemptions (management account and AWS service-linked roles) are outside this model.
- **Kubernetes RBAC (`rbac.authorization.k8s.io/v1` `Role`/`ClusterRole`):**
  Matches apiserver resource rules (`"*"`, exact `resource` or `resource/subresource`, and `"*/<subres>"` lowered via `Suffix("/<subres>") AND NOT Exact("/<subres>")` without wildcard glob injection; `"<res>/*"` such as `"pods/*"` matches only the literal string), `nonResourceURLs` trailing `*` trimming (`TrimRight`), and resource/non-resource request disjointness. Rejects `List`/`AdmissionReview` wrappers and unresolved `aggregationRule` fail-closed. *Scope:* standalone comparison models a `ClusterRole` under `ClusterRoleBinding` (cluster-wide namespace scope).
- **Kubernetes `NetworkPolicy` (`networking.k8s.io/v1`):**
  Isolation-aware lowering over `k8s:direction` (`ingress`/`egress`), exact `SetDefaults_NetworkPolicySpec` defaulting (omitted or empty `policyTypes` isolates `Ingress`, adding `Egress` if and only if `spec.egress` is non-empty), `ValidateIPBlock` strict-subset and IP-family `except` validation, address-family-scoped `ipBlock` matching (IPv4 CIDRs match only IPv4 peers; IPv6 CIDRs, including `::/0`, match only IPv6 peers), and same-namespace peer unification onto `k8s:peer_ns_label/kubernetes.io/metadata.name`. All selector-based peers (`podSelector` and/or `namespaceSelector`) require `k8s:peer_ns_label/kubernetes.io/metadata.name` to be present. *Scope:* compares single `NetworkPolicy` objects in isolation; a request without `k8s:peer_ns_label/kubernetes.io/metadata.name` models a cluster-external (non-pod) peer (matched only by omitted/empty `from`/`to` or `ipBlock`); for `k8s:direction == "egress"`, `source_ip` represents the peer destination IP address.
- **CIDR Firewall ACLs (`FirstMatch`):**
  Linear-size nested `(ite match(r_0) eff_0 (ite match(r_1) eff_1 ... default))`, preserving exact rule order.
- **IPv4/IPv6 Canonicalization:** IPv4 `a.b.c.d/p` embeds at `::ffff:0:0/96` as `(_ BitVec 128)` with prefix length `96 + p`. Non-nibble masks split at 4-bit boundaries so `/24` parents and `/25../27` subnets share bitvector atoms via CSE.
- **Case-Folding Soundness:** IAM/SCP `Action`/`NotAction` globs and `*IgnoreCase` matchers compile to explicit ASCII case-insensitive `(re.union (str.to_re "a") (str.to_re "A"))` regular languages, matching `eval_concrete` character-for-character.
- **Two-Level Lazy CEGAR + Unified `RegLan` Oracle:** Unfactored monolithic `str.in_re` + `bvand` encodings take `85.67 ms` at `50` statements and `4,112.54 ms` at `500` statements (`scripts/bench.py --include-baseline`), ~155× slower than `policy-smt`'s `26.54 ms` p95 on the same 500-statement IAM+CIDR refactor. `policy-smt` coalesces shared prefixes into compressed `PrefixTrie` `re.union` terms, solves propositional/`QF_BV` abstractions first over a persistent warm `z3 -smt2 -in` pipe (zero C++ FFI), and checks only minimal-implicant active string constraints via unified `(re.inter domain pos... (re.comp (re.union neg...)))`.
- **Delta Classification & Bounded Witness Canonicalization:** `diff_classify` partitions every policy pair into `equivalent`, `widened`, `narrowed`, or `both` and canonically minimizes each witness using zero extra Z3 roundtrips (fixed `512`-probe `eval_concrete` budget, deterministic across fresh solver instances).
- **Unified Incremental Dead-Rule Detector (`POL101..POL106`):** Single-load `(push 1)`/`(pop 1)` 5-pass analysis with deterministic `256`-query bounded `shadowed_by` cover attribution and shared SARIF 2.1.0 output (`policy_smt::sarif`), preserving exact policy equivalence under both joint pruning and single-rule deletion.
- **Mandatory Soundness Self-Check:** Every `SAT` model from Z3 — both before and after witness minimization — is evaluated by `policy_ir::eval::eval_concrete`. Any disagreement between Z3 and the concrete Rust interpreter halts with `InternalSoundnessError` (`exit 3`).
- **Fail-Closed Parsing (`exit 2`) & Typed Context Contract:** Unsupported IAM operators (`DateGreaterThan`, `ForAllValues:*`), IAM/SCP policy variables (`${...}` in values or condition keys), Envoy `safe_regex`, Kubernetes named ports or malformed `ipBlock.except`, unknown schema fields, Unicode scalars above SMT-LIB 2.6's `U+2FFFF` string alphabet ceiling, conflicting context key types across compared policies, and inputs exceeding safety bounds (`16 MiB`, `4,096` statements, `64` nesting depth, `64` wildcards per glob) are rejected explicitly rather than approximated. Each context key holds a single inferred sort (`String`, `Int` bounded to signed 64-bit `i64`, `Bool`, or `Ip`), and `Z3Solver` enforces a hard wall-clock deadline (`--timeout-ms` / `PolicyProver(timeout_ms=...)`).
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

# Classify semantic delta (equivalent | widened | narrowed | both) with minimized witnesses
./target/release/policy-prove diff-classify --dialect iam \
  tests/trophy_regressions/03_iam_ipv6_mapped_dual_stack_bypass/old.json \
  tests/trophy_regressions/03_iam_ipv6_mapped_dual_stack_bypass/new.json \
  --format json

# Compare AWS Organizations SCP effective permissions (repeat --old-scp for OU layers; comma-separate multi-SCP layers)
./target/release/policy-prove check-scp \
  --old-scp tests/trophy_regressions/07_scp_implicit_deny_missing_allow/old.json \
  --old-identity tests/trophy_regressions/07_scp_implicit_deny_missing_allow/identity.json \
  --new-scp tests/trophy_regressions/07_scp_implicit_deny_missing_allow/new.json \
  --format text

# Compare standalone Kubernetes RBAC or NetworkPolicy JSON manifests (kubectl get -o json)
./target/release/policy-prove check-k8s --kind auto \
  tests/trophy_regressions/08_k8s_rbac_subresource_exec_leak/old.json \
  tests/trophy_regressions/08_k8s_rbac_subresource_exec_leak/new.json \
  --format json

# Detect dead, shadowed, and redundant rules (POL101..POL106) with cover attribution
./target/release/policy-prove shadowed --dialect iam policy.json --format sarif

# Check whether a candidate policy stays within a permission boundary
./target/release/policy-prove subsumes --dialect cidr candidate.json boundary.json --format json

# Legacy single-policy audit (POL003) and standalone SMT-LIB 2.6 emission
./target/release/policy-prove audit --dialect iam policy.json
./target/release/policy-prove emit-smt2 --dialect iam old.json new.json > query.smt2
```

**Exit codes:** `0` `Equivalent` / `Subsumes` / clean audit · `1` `NonEquivalent` / `Widened` / `Narrowed` / `Both` / `NotSubsumed` / dead-rule findings · `2` parse/schema/I/O error · `3` internal soundness check failure.

### Python SDK (`smt_policy_equiv`)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install maturin pytest
maturin develop --release -m crates/policy-py/Cargo.toml
```

```python
import smt_policy_equiv as spe

verdict = spe.diff_policies(old_json, new_json, dialect="iam")
report = spe.diff_classify(old_json, new_json, dialect="iam")
# {"classification": "widened", "widened_witness": {..., "summary": "..."}, "narrowed_witness": None}

prover = spe.PolicyProver()  # Reuses a persistent warm Z3 session across calls (releases GIL)
sub = prover.check_subsumes(candidate_json, boundary_json, dialect="cidr")
shadow = prover.detect_shadowed_rules(iam_json, dialect="iam", format="sarif", artifact_uri="policy.json")
scp_delta = prover.check_scp([[full_scp, guard_scp]], identity_json, [new_scp])
k8s_delta = prover.check_k8s(old_manifest_json, new_manifest_json, kind="auto")
smt2_script = spe.emit_smtlib2(old_json, new_json, dialect="iam")
```

## Cloud-Security Trophy Corpus

All 9 fixtures under `tests/trophy_regressions/` are verified end-to-end in `tests/test_bench_500_rules.py`:

| Fixture | Dialect | Delta | Minimal Witness Synthesized & Verified (`eval_concrete`) |
|---|---|---|---|
| `01_iam_not_resource_bucket_root` | `iam` | `widened` | `action="s3:getobject"`, `resource="arn:aws:s3:::prod-data/secrets"` |
| `02_iam_string_not_like_missing_tag` | `iam` | `widened` | `action="s3:putobject"`, `resource="arn:aws:s3:::finance-ledger/"`, `context={}` |
| `03_iam_ipv6_mapped_dual_stack_bypass` | `iam` | `widened` | `action="s3:getobject"`, `resource="arn:aws:s3:::internal-artifacts/"`, `source_ip="2001:db8::1"` |
| `04_iam_not_action_service_leak` | `iam` | `widened` | `action=""` (outside `s3:Put*`/`s3:Delete*`), `resource="arn:aws:s3:::analytics-lake/"` |
| `05_envoy_not_rule_path_normalization` | `envoy` | `widened` | `resource="/api/admin"` (trailing-slash bypass of `not_rule` `/api/admin/`) |
| `06_cidr_first_match_rule_reorder` | `cidr` | `widened` | `source_ip="192.0.2.5"`, `dst_port=443`, `proto=6` (shadowed `/32` deny) |
| `07_scp_implicit_deny_missing_allow` | `scp` | `narrowed` | `action="s3:getobject"`, `resource="arn:aws:s3:::prod-orders"` (missing `FullAWSAccess` implicit deny) |
| `08_k8s_rbac_subresource_exec_leak` | `k8s-rbac` | `widened` | `action="create"`, `resource="a/exec"`, `context={"k8s:apigroup":"","k8s:namespace":"prod"}` |
| `09_k8s_netpol_peer_and_vs_or_bypass` | `k8s-netpol` | `widened` | `dst_port=5432`, `proto=6`, `context={"k8s:direction":"ingress","k8s:namespace":"prod","k8s:peer_ns_label/env":"prod","k8s:peer_ns_label/kubernetes.io/metadata.name":"","k8s:pod_label/tier":"db"}` |

## Measured CPU Performance & Differential Fuzzing

Recorded on Linux `x86_64` (`smt-policy-equiv` `v0.2.0`, Z3 `5.4.1`, Rust `1.100.1` / release, MSRV `1.85.0` verified, Python `3.13.5`, CPU-only; GPU: not measured) via `scripts/bench.py --include-baseline` (`n = 21` warm iterations per case; single-shot Z3 invocation for the naive baseline):

| Benchmark | Verdict | Min | p50 | p95 | Max |
|---|---|---:|---:|---:|---:|
| IAM 500-rule trie refactor (500 → 5 regional) | `equivalent` | `36.15 ms` | `47.16 ms` | **`63.44 ms`** | `103.99 ms` |
| IAM 500-rule trie refactor (500 → 5 regional, rule-499 leak) | `non_equivalent` | `35.38 ms` | `47.30 ms` | **`63.33 ms`** | `100.05 ms` |
| IAM + CIDR 500-rule `/24 → 2×/25` split | `equivalent` | `17.30 ms` | `19.66 ms` | **`26.54 ms`** | `26.74 ms` |
| IAM + CIDR 500-rule `/24 → 2×/25` split (bug) | `non_equivalent` | `34.61 ms` | `44.92 ms` | **`52.31 ms`** | `52.66 ms` |
| CIDR 500-rule first-match `/24 → 2×/25` split | `equivalent` | `34.21 ms` | `47.53 ms` | **`48.94 ms`** | `51.81 ms` |
| CIDR 500-rule first-match `/24 → 2×/25` split (bug) | `non_equivalent` | `79.11 ms` | `101.53 ms` | **`112.06 ms`** | `113.56 ms` |
| SCP 500-rule effective `/24 → 2×/25` split (`diff_classify`) | `equivalent` | `23.89 ms` | `33.55 ms` | **`43.02 ms`** | `44.80 ms` |
| SCP 500-rule effective `/24 → 2×/25` split (bug + minimizer) | `widened` | `91.96 ms` | `116.71 ms` | **`214.94 ms`** | `220.78 ms` |
| K8s NetworkPolicy 500-rule `/24 → 2×/25` split (`diff_classify`) | `equivalent` | `35.80 ms` | `43.61 ms` | **`49.05 ms`** | `49.95 ms` |
| K8s NetworkPolicy 500-rule `/24 → 2×/25` split (bug + minimizer) | `widened` | `80.32 ms` | `96.70 ms` | **`116.95 ms`** | `123.76 ms` |
| Shadowed 100-rule first-match dead-rule audit (`20` dead) | `20 dead` | `79.45 ms` | `104.33 ms` | **`246.65 ms`** | `498.27 ms` |
| Naive unfactored `str.in_re` + `bvand` baseline (`500` statements, single-shot) | `unsat` | `4,112.54 ms` | — | — | — |

- **Differential fuzzing & raw-manifest oracle parity (`crates/policy-smt/tests/differential_fuzz.rs`):** `12,000` `proptest`-generated IAM/Envoy/CIDR/SCP policy pairs (`2,000` IAM basic, `2,000` IAM conditions, `2,000` Envoy RBAC, `2,000` CIDR ACL, `2,000` diff + subsumes, `2,000` AWS SCP effective) checked across `144` concrete boundary probes per `Equivalent` verdict, plus `2,000` Kubernetes RBAC pairs (`144` K8s RBAC boundary probes) and `2,000` Kubernetes `NetworkPolicy` pairs (`144` K8s NetworkPolicy boundary probes) — **`16,000` pairs total** with independent raw-manifest reference evaluators (`ref_eval_aws_scp`, `ref_eval_k8s_rbac`, `ref_eval_k8s_netpol`) and `eval_concrete` round-trip verification on every witness: **`0` false counterexamples, `0` unsound equivalences** (`47.5 s` total).

## Verification

```bash
./scripts/verify.sh && ./scripts/security.sh
```

- `./scripts/verify.sh` runs `cargo fmt --check`, `cargo clippy -D warnings` (MSRV `1.85.0` and default toolchain), `cargo test --workspace --locked --release` (including the 16,000-pair differential fuzzer, dead-rule pruning proofs, and soundness regressions), and builds + tests the PyO3 Python SDK via `maturin` and `pytest`. It fails non-zero by default if `z3`, MSRV `1.85.0`, or Python `maturin`/`pytest` are missing; pass `--allow-partial` to run available non-Z3/partial checks (prints `PARTIAL CHECKS PASSED`) or set `Z3_SHA256=<hex>` to enforce pinned Z3 binary verification.
- `./scripts/security.sh` installs SHA-256-pinned scanners and runs `gitleaks dir`, `gitleaks git`, `cargo-audit`, and `pip-audit -r requirements-dev.txt --strict` (pass `--offline` to run cached `gitleaks` and `cargo-audit --no-fetch` without outbound network access).

```bash
# Reproduce the 500-rule CPU latency benchmark (pass --include-baseline for the unfactored comparator)
python3 scripts/bench.py
```

## License

MIT License — Copyright (c) 2026 Paul E. Bergeron. See [LICENSE](LICENSE).

Bundled WOFF2 font binaries embedded in `assets/smt-pipeline.svg` and `assets/smt-pipeline-dark.svg` are licensed under their respective upstream font licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
