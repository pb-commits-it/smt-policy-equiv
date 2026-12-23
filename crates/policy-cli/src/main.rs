#![forbid(unsafe_code)]

mod format;
mod sarif;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use policy_ir::error::MAX_INPUT_BYTES;
use policy_ir::{parse_policy, Dialect};
use policy_smt::{
    emit_diff_smtlib2, solver::DEFAULT_TIMEOUT_MS, DiffVerdict, SmtError, SubsumesVerdict, Z3Solver,
};

#[derive(Parser)]
#[command(
    name = "policy-prove",
    version,
    about = "Decidable SMT-LIB2 policy equivalence prover for AWS IAM, Envoy RBAC, and CIDR ACLs"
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
}

impl From<CliDialect> for Dialect {
    fn from(d: CliDialect) -> Self {
        match d {
            CliDialect::Iam => Dialect::Iam,
            CliDialect::Envoy => Dialect::Envoy,
            CliDialect::Cidr => Dialect::Cidr,
        }
    }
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
    /// Report unreachable, shadowed, or redundant statements in a single policy
    Audit {
        #[arg(long, value_enum)]
        dialect: CliDialect,
        policy_file: PathBuf,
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
        Commands::EmitSmt2 {
            dialect,
            old_file,
            new_file,
        } => {
            let d: Dialect = dialect.into();
            let (old_src, new_src) = match (read_bounded(&old_file), read_bounded(&new_file)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let (old_ir, new_ir) = match (parse_policy(d, &old_src), parse_policy(d, &new_src)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("parse error: {e}");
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
