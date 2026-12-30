#![forbid(unsafe_code)]

mod format;
mod sarif;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use policy_ir::error::MAX_INPUT_BYTES;
use policy_ir::{
    intersect_effective_policy, parse_k8s_netpol, parse_k8s_rbac, parse_policy, parse_scp_policy,
    Dialect, PolicyIr,
};
use policy_smt::{
    emit_diff_smtlib2, solver::DEFAULT_TIMEOUT_MS, DeltaClassification, DiffVerdict, SmtError,
    SubsumesVerdict, Z3Solver,
};
use serde_json::Value;

#[derive(Parser)]
#[command(
    name = "policy-prove",
    version,
    about = "Decidable SMT-LIB2 policy equivalence prover for AWS IAM, AWS SCP, Envoy RBAC, CIDR ACLs, Kubernetes RBAC, and Kubernetes NetworkPolicy"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliDialect {
    Iam,
    Envoy,
    Cidr,
    Scp,
    #[value(name = "k8s-rbac")]
    K8sRbac,
    #[value(name = "k8s-netpol")]
    K8sNetpol,
}

impl From<CliDialect> for Dialect {
    fn from(d: CliDialect) -> Self {
        match d {
            CliDialect::Iam => Dialect::Iam,
            CliDialect::Envoy => Dialect::Envoy,
            CliDialect::Cidr => Dialect::Cidr,
            CliDialect::Scp => Dialect::AwsScp,
            CliDialect::K8sRbac => Dialect::K8sRbac,
            CliDialect::K8sNetpol => Dialect::K8sNetworkPolicy,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum K8sKindArg {
    Auto,
    Rbac,
    Netpol,
}

#[derive(Clone, Copy, ValueEnum)]
enum DiffFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum SubsumesFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Prove equivalence between two policies (`Auth(new, r) XOR Auth(old, r)`)
    Diff {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        old_file: PathBuf,
        new_file: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Classify semantic delta (`equivalent`, `widened`, `narrowed`, `both`) with minimized witnesses
    DiffClassify {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        old_file: PathBuf,
        new_file: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Check if `candidate` is subsumed by `boundary` (`Auth(candidate, r) => Auth(boundary, r)`)
    Subsumes {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        candidate_file: PathBuf,
        boundary_file: PathBuf,
        #[arg(long, value_enum, default_value_t = SubsumesFormat::Text)]
        format: SubsumesFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Report unreachable, shadowed, or redundant statements in a single policy (v0.1 audit)
    Audit {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        policy_file: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Detect unreachable, shadowed, and redundant rules (POL101..POL106) with cover attribution
    Shadowed {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        policy_file: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Compare or audit AWS Organizations SCP effective permissions (`org_scp AND identity`)
    CheckScp {
        /// SCP hierarchy layer(s); repeat for OU layers, comma-separate for multiple SCPs per layer
        #[arg(long = "old-scp", required = true)]
        old_scp: Vec<String>,
        #[arg(long = "old-identity")]
        old_identity: PathBuf,
        /// Candidate SCP hierarchy layer(s); defaults to `--old-scp` when only `--new-identity` is set
        #[arg(long = "new-scp")]
        new_scp: Vec<String>,
        /// Candidate identity policy; defaults to `--old-identity` when `--new-scp` is set
        #[arg(long = "new-identity")]
        new_identity: Option<PathBuf>,
        /// Run dead/shadowed-rule detection on the effective policy (mutually exclusive with `--new-*`)
        #[arg(long)]
        shadowed: bool,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Classify semantic delta between two standalone Kubernetes RBAC or NetworkPolicy JSON manifests
    CheckK8s {
        #[arg(long, value_enum, default_value_t = K8sKindArg::Auto)]
        kind: K8sKindArg,
        old_file: PathBuf,
        new_file: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
        timeout_ms: u64,
    },
    /// Emit a standalone SMT-LIB 2.6 script for `Auth(old, r) XOR Auth(new, r)`
    EmitSmt2 {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        old_file: PathBuf,
        new_file: PathBuf,
    },
}

fn read_bounded(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    let limit = (MAX_INPUT_BYTES as u64) + 1;
    let mut buf = String::new();
    file.take(limit)
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "`{}` exceeds maximum policy size ({MAX_INPUT_BYTES} bytes)",
            path.display()
        ));
    }
    Ok(buf)
}

fn map_smt_err(err: SmtError) -> ExitCode {
    eprintln!("error: {}", format::sanitize_terminal(&err.to_string()));
    match err {
        SmtError::InternalSoundnessError(_) => ExitCode::from(3),
        _ => ExitCode::from(2),
    }
}

fn parse_scp_layer_specs(specs: &[String]) -> Result<Vec<Vec<PolicyIr>>, String> {
    if specs.is_empty() {
        return Err("at least one --old-scp / --new-scp layer is required".to_string());
    }
    let mut layers = Vec::with_capacity(specs.len());
    for (layer_idx, spec) in specs.iter().enumerate() {
        let mut policies = Vec::new();
        for seg in spec.split(',') {
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "empty SCP path segment in layer {layer_idx} specification `{spec}`"
                ));
            }
            let src = read_bounded(Path::new(trimmed))?;
            let ir = parse_scp_policy(&src)
                .map_err(|e| format!("parse error in SCP `{trimmed}`: {e}"))?;
            policies.push(ir);
        }
        layers.push(policies);
    }
    Ok(layers)
}

fn build_effective_scp(layer_specs: &[String], identity_path: &Path) -> Result<PolicyIr, String> {
    let layers = parse_scp_layer_specs(layer_specs)?;
    let id_src = read_bounded(identity_path)?;
    let id_ir = parse_policy(Dialect::Iam, &id_src)
        .map_err(|e| format!("parse error in identity `{}`: {e}", identity_path.display()))?;
    let layer_refs: Vec<&[PolicyIr]> = layers.iter().map(Vec::as_slice).collect();
    intersect_effective_policy(&layer_refs, &id_ir)
        .map_err(|e| format!("SCP intersection error: {e}"))
}

fn detect_k8s_dialect(src: &str, label: &str) -> Result<Dialect, String> {
    let val: Value =
        serde_json::from_str(src).map_err(|e| format!("JSON parse error in `{label}`: {e}"))?;
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string `kind` field in Kubernetes manifest `{label}`"))?;
    match kind {
        "Role" | "ClusterRole" => Ok(Dialect::K8sRbac),
        "NetworkPolicy" => Ok(Dialect::K8sNetworkPolicy),
        other if other == "List" || other.ends_with("List") || other == "AdmissionReview" => {
            Err(format!(
                "unsupported Kubernetes wrapper kind `{other}` in `{label}`; extract a single Role, ClusterRole, or NetworkPolicy object"
            ))
        }
        other => Err(format!(
            "unsupported Kubernetes kind `{other}` in `{label}` (expected `Role`, `ClusterRole`, or `NetworkPolicy`)"
        )),
    }
}

fn emit_diff_classify_output(
    report: &policy_smt::DiffClassificationReport,
    format: DiffFormat,
    artifact_uri: &str,
) -> ExitCode {
    match format {
        DiffFormat::Text => print!("{}", format::format_diff_classify_text(report)),
        DiffFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(report).expect("serialize classification report")
            );
        }
        DiffFormat::Sarif => {
            let s = sarif::diff_classify_to_sarif(report, artifact_uri);
            println!(
                "{}",
                serde_json::to_string_pretty(&s).expect("serialize sarif")
            );
        }
    }
    match report.classification {
        DeltaClassification::Equivalent => ExitCode::from(0),
        DeltaClassification::Widened
        | DeltaClassification::Narrowed
        | DeltaClassification::Both => ExitCode::from(1),
    }
}

fn emit_shadow_report_output(
    report: &policy_smt::ShadowReport,
    format: DiffFormat,
    artifact_uri: &str,
) -> ExitCode {
    match format {
        DiffFormat::Text => print!("{}", format::format_shadow_report_text(report)),
        DiffFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(report).expect("serialize shadow report")
            );
        }
        DiffFormat::Sarif => {
            let s = sarif::shadow_report_to_sarif(report, artifact_uri);
            println!(
                "{}",
                serde_json::to_string_pretty(&s).expect("serialize sarif")
            );
        }
    }
    if report.dead_count == 0 {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Commands::Diff {
            dialect,
            old_file,
            new_file,
            format,
            timeout_ms,
        } => {
            let d: Dialect = dialect.into();
            let (old_src, new_src) = match (read_bounded(&old_file), read_bounded(&new_file)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let (old_ir, new_ir) = match (parse_policy(d, &old_src), parse_policy(d, &new_src)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let verdict = match solver.diff_policies(&old_ir, &new_ir) {
                Ok(v) => v,
                Err(e) => return map_smt_err(e),
            };
            match format {
                DiffFormat::Text => print!("{}", format::format_diff_text(&verdict)),
                DiffFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&verdict).expect("serialize verdict")
                    );
                }
                DiffFormat::Sarif => {
                    let s = sarif::diff_to_sarif(&verdict, &new_file.to_string_lossy());
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&s).expect("serialize sarif")
                    );
                }
            }
            match verdict {
                DiffVerdict::Equivalent => ExitCode::from(0),
                DiffVerdict::NonEquivalent { .. } => ExitCode::from(1),
            }
        }
        Commands::DiffClassify {
            dialect,
            old_file,
            new_file,
            format,
            timeout_ms,
        } => {
            let d: Dialect = dialect.into();
            let (old_src, new_src) = match (read_bounded(&old_file), read_bounded(&new_file)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let (old_ir, new_ir) = match (parse_policy(d, &old_src), parse_policy(d, &new_src)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let report = match solver.diff_classify(&old_ir, &new_ir) {
                Ok(r) => r,
                Err(e) => return map_smt_err(e),
            };
            emit_diff_classify_output(&report, format, &new_file.to_string_lossy())
        }
        Commands::Subsumes {
            dialect,
            candidate_file,
            boundary_file,
            format,
            timeout_ms,
        } => {
            let d: Dialect = dialect.into();
            let (c_src, b_src) = match (read_bounded(&candidate_file), read_bounded(&boundary_file))
            {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let (c_ir, b_ir) = match (parse_policy(d, &c_src), parse_policy(d, &b_src)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let verdict = match solver.check_subsumes(&c_ir, &b_ir) {
                Ok(v) => v,
                Err(e) => return map_smt_err(e),
            };
            match format {
                SubsumesFormat::Text => print!("{}", format::format_subsumes_text(&verdict)),
                SubsumesFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&verdict).expect("serialize subsumes")
                    );
                }
            }
            match verdict {
                SubsumesVerdict::Subsumes => ExitCode::from(0),
                SubsumesVerdict::NotSubsumed { .. } => ExitCode::from(1),
            }
        }
        Commands::Audit {
            dialect,
            policy_file,
            format,
            timeout_ms,
        } => {
            let d: Dialect = dialect.into();
            let src = match read_bounded(&policy_file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let ir = match parse_policy(d, &src) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let findings = match solver.audit_policy(&ir) {
                Ok(f) => f,
                Err(e) => return map_smt_err(e),
            };
            match format {
                DiffFormat::Text => print!("{}", format::format_audit_text(&findings)),
                DiffFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&findings).expect("serialize findings")
                    );
                }
                DiffFormat::Sarif => {
                    let s = sarif::audit_to_sarif(&findings, &policy_file.to_string_lossy());
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&s).expect("serialize sarif")
                    );
                }
            }
            if findings.is_empty() {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        Commands::Shadowed {
            dialect,
            policy_file,
            format,
            timeout_ms,
        } => {
            let d: Dialect = dialect.into();
            let src = match read_bounded(&policy_file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let ir = match parse_policy(d, &src) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let report = match solver.detect_shadowed_rules(&ir) {
                Ok(r) => r,
                Err(e) => return map_smt_err(e),
            };
            emit_shadow_report_output(&report, format, &policy_file.to_string_lossy())
        }
        Commands::CheckScp {
            old_scp,
            old_identity,
            new_scp,
            new_identity,
            shadowed,
            format,
            timeout_ms,
        } => {
            if shadowed {
                if !new_scp.is_empty() || new_identity.is_some() {
                    eprintln!(
                        "error: {}",
                        format::sanitize_terminal(
                            "`--shadowed` cannot be combined with `--new-scp` or `--new-identity`"
                        )
                    );
                    return ExitCode::from(2);
                }
                let eff = match build_effective_scp(&old_scp, &old_identity) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("error: {}", format::sanitize_terminal(&e));
                        return ExitCode::from(2);
                    }
                };
                let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                    Ok(s) => s,
                    Err(e) => return map_smt_err(e),
                };
                let report = match solver.detect_shadowed_rules(&eff) {
                    Ok(r) => r,
                    Err(e) => return map_smt_err(e),
                };
                return emit_shadow_report_output(&report, format, &old_identity.to_string_lossy());
            }

            if new_scp.is_empty() && new_identity.is_none() {
                eprintln!(
                    "error: {}",
                    format::sanitize_terminal(
                        "specify `--new-scp` and/or `--new-identity` to compare effective SCP permissions, or pass `--shadowed`"
                    )
                );
                return ExitCode::from(2);
            }

            let old_eff = match build_effective_scp(&old_scp, &old_identity) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let target_scps = if new_scp.is_empty() {
                &old_scp
            } else {
                &new_scp
            };
            let target_id = new_identity.as_deref().unwrap_or(&old_identity);
            let new_eff = match build_effective_scp(target_scps, target_id) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };

            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let report = match solver.diff_classify(&old_eff, &new_eff) {
                Ok(r) => r,
                Err(e) => return map_smt_err(e),
            };
            let artifact = new_identity
                .as_deref()
                .map(|p| p.to_string_lossy().into_owned())
                .or_else(|| {
                    new_scp
                        .first()
                        .and_then(|s| s.split(',').next())
                        .map(|s| s.trim().to_string())
                })
                .unwrap_or_else(|| old_identity.to_string_lossy().into_owned());
            emit_diff_classify_output(&report, format, &artifact)
        }
        Commands::CheckK8s {
            kind,
            old_file,
            new_file,
            format,
            timeout_ms,
        } => {
            let (old_src, new_src) = match (read_bounded(&old_file), read_bounded(&new_file)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let (old_ir, new_ir) = match kind {
                K8sKindArg::Rbac => match (parse_k8s_rbac(&old_src), parse_k8s_rbac(&new_src)) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => {
                        eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                        return ExitCode::from(2);
                    }
                },
                K8sKindArg::Netpol => {
                    match (parse_k8s_netpol(&old_src), parse_k8s_netpol(&new_src)) {
                        (Ok(a), Ok(b)) => (a, b),
                        (Err(e), _) | (_, Err(e)) => {
                            eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                            return ExitCode::from(2);
                        }
                    }
                }
                K8sKindArg::Auto => {
                    let old_d = match detect_k8s_dialect(&old_src, &old_file.to_string_lossy()) {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("error: {}", format::sanitize_terminal(&e));
                            return ExitCode::from(2);
                        }
                    };
                    let new_d = match detect_k8s_dialect(&new_src, &new_file.to_string_lossy()) {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("error: {}", format::sanitize_terminal(&e));
                            return ExitCode::from(2);
                        }
                    };
                    if old_d != new_d {
                        eprintln!(
                            "error: {}",
                            format::sanitize_terminal(
                                "mismatched Kubernetes manifest kinds: both manifests must be RBAC (Role/ClusterRole) or both NetworkPolicy"
                            )
                        );
                        return ExitCode::from(2);
                    }
                    match (parse_policy(old_d, &old_src), parse_policy(new_d, &new_src)) {
                        (Ok(a), Ok(b)) => (a, b),
                        (Err(e), _) | (_, Err(e)) => {
                            eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                            return ExitCode::from(2);
                        }
                    }
                }
            };

            let mut solver = match Z3Solver::with_timeout(timeout_ms) {
                Ok(s) => s,
                Err(e) => return map_smt_err(e),
            };
            let report = match solver.diff_classify(&old_ir, &new_ir) {
                Ok(r) => r,
                Err(e) => return map_smt_err(e),
            };
            emit_diff_classify_output(&report, format, &new_file.to_string_lossy())
        }
        Commands::EmitSmt2 {
            dialect,
            old_file,
            new_file,
        } => {
            let d: Dialect = dialect.into();
            let (old_src, new_src) = match (read_bounded(&old_file), read_bounded(&new_file)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("error: {}", format::sanitize_terminal(&e));
                    return ExitCode::from(2);
                }
            };
            let (old_ir, new_ir) = match (parse_policy(d, &old_src), parse_policy(d, &new_src)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("parse error: {}", format::sanitize_terminal(&e.to_string()));
                    return ExitCode::from(2);
                }
            };
            match emit_diff_smtlib2(&old_ir, &new_ir) {
                Ok(smt) => {
                    print!("{smt}");
                    ExitCode::from(0)
                }
                Err(e) => map_smt_err(e),
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::from(0)
            };
        }
    };
    run(cli)
}
