# Cloud-Security Trophy Regressions

Nine subtle policy refactoring bugs across AWS IAM, AWS Organizations SCPs, Envoy v3 HTTP RBAC, stateless CIDR ACLs, Kubernetes RBAC, and Kubernetes `NetworkPolicy`. Every fixture is verified by `pytest tests/test_bench_500_rules.py` and reproduces a concrete `eval_concrete`-checked witness via `policy-prove`.

| Fixture | Dialect | Subtle Failure Mode |
|---|---|---|
| `01_iam_not_resource_bucket_root` | `iam` | Refactoring `Allow`+`Deny` into `NotResource: ".../secrets/*"` + `Deny NotResource` still leaks the exact prefix root `arn:aws:s3:::prod-data/secrets`. |
| `02_iam_string_not_like_missing_tag` | `iam` | Dropping `Null: false` from an `Allow` + `StringNotLike` guard lets untagged requests match `StringNotLike` (which evaluates `true` on absent keys in AWS IAM). |
| `03_iam_ipv6_mapped_dual_stack_bypass` | `iam` | Blocking IPv4 `0.0.0.0/0` minus `::ffff:192.0.2.0/120` leaves native IPv6 addresses outside `2001:db8:cafe::/48` unblocked. |
| `04_iam_not_action_service_leak` | `iam` | Replacing explicit `s3:Get*`/`s3:List*` with `NotAction: ["s3:Put*", "s3:Delete*"]` permits unrelated service actions. |
| `05_envoy_not_rule_path_normalization` | `envoy` | Tightening `not_rule` prefix from `/api/admin` to `/api/admin/` re-exposes `/api/admin` (trailing-slash bypass). |
| `06_cidr_first_match_rule_reorder` | `cidr` | Moving a `/32` `deny` rule beneath a `/24` `allow` rule in `first_match` mode silently shadows the host block (`192.0.2.5`). |
| `07_scp_implicit_deny_missing_allow` | `scp` | Detaching `FullAWSAccess` leaves a deny-only SCP whose effective intersection with member-account identity policies implicitly denies every request (`narrowed`). |
| `08_k8s_rbac_subresource_exec_leak` | `k8s-rbac` | Adding `pods/exec` and `*/exec` subresource rules grants interactive container execution beyond read-only `pods` / `pods/log` (`widened`). |
| `09_k8s_netpol_peer_and_vs_or_bypass` | `k8s-netpol` | Splitting a single `from` entry (`namespaceSelector` AND `podSelector`) into two list items turns conjunction into disjunction (`OR`), allowing pods from unrelated namespaces or roles (`widened`). |
