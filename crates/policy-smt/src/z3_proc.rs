use std::collections::BTreeMap;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::error::SmtError;
use crate::sexpr::{extract_value_bindings, read_sexpr, SExpr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SatStatus {
    Sat,
    Unsat,
    Unknown,
}

/// Resolve the Z3 executable path via `Z3_BIN`, repo-local `.toolchain/bin/z3`, or `PATH`.
pub fn resolve_z3_bin() -> PathBuf {
    if let Ok(p) = std::env::var("Z3_BIN") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors().take(4) {
            let candidate = ancestor.join(".toolchain/bin/z3");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let manifest_local = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.toolchain/bin/z3");
    if manifest_local.is_file() {
        return manifest_local;
    }
    PathBuf::from("z3")
}

/// Persistent warm `z3 -smt2 -in` subprocess communicating over stdio pipes.
pub struct Z3Process {
    z3_bin: PathBuf,
    timeout_ms: u64,
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Z3Process {
    pub fn spawn(z3_bin: &Path, timeout_ms: u64) -> Result<Self, SmtError> {
        let mut child = Command::new(z3_bin)
            .args(["-smt2", "-in"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| SmtError::SolverNotFound(format!("{}: {e}", z3_bin.display())))?;

        let stdin = BufWriter::new(
            child
                .stdin
                .take()
                .ok_or_else(|| SmtError::SolverProtocol("failed to capture z3 stdin".into()))?,
        );
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| SmtError::SolverProtocol("failed to capture z3 stdout".into()))?,
        );
        Ok(Self {
            z3_bin: z3_bin.to_path_buf(),
            timeout_ms,
            child,
            stdin,
            stdout,
        })
    }

    pub fn respawn(&mut self) -> Result<(), SmtError> {
        self.terminate_child();
        let fresh = Self::spawn(&self.z3_bin, self.timeout_ms)?;
        *self = fresh;
        Ok(())
    }

    pub fn send(&mut self, script: &str) -> Result<(), SmtError> {
        self.stdin.write_all(script.as_bytes())?;
        if !script.ends_with('\n') {
            self.stdin.write_all(b"\n")?;
        }
        self.stdin.flush()?;
        Ok(())
    }

    pub fn reset(&mut self) -> Result<(), SmtError> {
        let cmd = format!("(reset)\n(set-option :timeout {})\n", self.timeout_ms);
        if self.send(&cmd).is_err() {
            self.respawn()?;
            self.send(&format!("(set-option :timeout {})\n", self.timeout_ms))?;
        }
        Ok(())
    }

    pub fn check_sat(&mut self) -> Result<SatStatus, SmtError> {
        self.check_sat_cmd("(check-sat)")
    }

    pub fn check_sat_tactic(&mut self, tactic: &str) -> Result<SatStatus, SmtError> {
        self.check_sat_cmd(&format!("(check-sat-using {tactic})"))
    }

    fn check_sat_cmd(&mut self, cmd: &str) -> Result<SatStatus, SmtError> {
        self.send(cmd)?;
        let resp = read_sexpr(&mut self.stdout)?;
        match resp {
            SExpr::Atom(ref a) if a == "sat" => Ok(SatStatus::Sat),
            SExpr::Atom(ref a) if a == "unsat" => Ok(SatStatus::Unsat),
            SExpr::Atom(ref a) if a == "unknown" => Ok(SatStatus::Unknown),
            other => Err(SmtError::SolverProtocol(format!(
                "unexpected check-sat output: {other:?}"
            ))),
        }
    }

    pub fn reason_unknown(&mut self) -> String {
        if self.send("(get-info :reason-unknown)").is_err() {
            return "unknown".to_string();
        }
        match read_sexpr(&mut self.stdout) {
            Ok(expr) => format!("{expr:?}"),
            Err(_) => "unknown".to_string(),
        }
    }

    pub fn get_values(&mut self, vars: &[String]) -> Result<BTreeMap<String, SExpr>, SmtError> {
        if vars.is_empty() {
            return Ok(BTreeMap::new());
        }
        let cmd = format!("(get-value ({}))", vars.join(" "));
        self.send(&cmd)?;
        let resp = read_sexpr(&mut self.stdout)?;
        extract_value_bindings(&resp)
    }

    pub fn get_unsat_core(&mut self) -> Result<Vec<String>, SmtError> {
        self.send("(get-unsat-core)")?;
        let resp = read_sexpr(&mut self.stdout)?;
        match resp {
            SExpr::List(items) => items
                .into_iter()
                .map(|it| match it {
                    SExpr::Atom(a) => Ok(a),
                    other => Err(SmtError::SolverProtocol(format!(
                        "unexpected unsat-core item: {other:?}"
                    ))),
                })
                .collect(),
            other => Err(SmtError::SolverProtocol(format!(
                "unexpected unsat-core output: {other:?}"
            ))),
        }
    }

    fn terminate_child(&mut self) {
        let _ = self.stdin.write_all(b"(exit)\n");
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Z3Process {
    fn drop(&mut self) {
        self.terminate_child();
    }
}
