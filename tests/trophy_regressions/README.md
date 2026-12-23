# Cloud-Security Trophy Regressions

Six subtle policy refactoring bugs across AWS IAM, Envoy v3 HTTP RBAC, and stateless CIDR ACLs. Every pair is verified by `pytest tests/test_bench_500_rules.py` and reproduces a concrete `eval_concrete`-checked escalation witness via `policy-prove diff`.

| Fixture | Dialect | Subtle Failure Mode |
|---|---|---|
| `01_iam_not_resource_bucket_root` | `iam` | Refactoring `Allow`+`Deny` into `NotResource: ".../secrets/*"` + `Deny NotResource` still leaks the exact prefix root `arn:aws:s3:::prod-data/secrets`. |
| `02_iam_string_not_like_missing_tag` | `iam` | Dropping `Null: false` from an `Allow` + `StringNotLike` guard lets untagged requests match `StringNotLike` (which evaluates `true` on absent keys in AWS IAM). |
| `03_iam_ipv6_mapped_dual_stack_bypass` | `iam` | Blocking IPv4 `0.0.0.0/0` minus `::ffff:192.0.2.0/120` leaves native IPv6 addresses outside `2001:db8:cafe::/48` unblocked. |
| `04_iam_not_action_service_leak` | `iam` | Replacing explicit `s3:Get*`/`s3:List*` with `NotAction: ["s3:Put*", "s3:Delete*"]` permits unrelated service actions. |
| `05_envoy_not_rule_path_normalization` | `envoy` | Tightening `not_rule` prefix from `/api/admin` to `/api/admin/` re-exposes `/api/admin` (trailing-slash bypass). |
| `06_cidr_first_match_rule_reorder` | `cidr` | Moving a `/32` `deny` rule beneath a `/24` `allow` rule in `first_match` mode silently shadows the host block (`192.0.2.5`). |
